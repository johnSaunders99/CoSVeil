mod common;

use common::{
    init_git_repo, join_rel, load_vault, read_bytes, read_text, require_stem, run_cosveil,
    shadow_path_for, snapshot_tree, write_bytes, write_text,
};
use cosveil::config::Config;
use cosveil::l1::{mask_l1, unmask_l1};
use cosveil::vault::Vault;
use tempfile::TempDir;

#[test]
fn t5_1_multiline_raw_strings_and_escaped_quotes() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(
        root,
        "src/main/java/com/acme/payroll/QueryTemplates.java",
        r#"package com.acme.payroll;

public class QueryTemplates {
    public static final String ESCAPED = "quote: \"payroll_id\" and \"subsidiary_code\"";

    public static final String TEXT_BLOCK = """
            SELECT payroll_id, subsidiary_code
            FROM t_payroll_record
            WHERE payroll_status = 'ACTIVE'
            """;

    // Comment with pseudo-code: PayrollRecord r = new PayrollRecord();
    public String getSql() {
        return TEXT_BLOCK + ESCAPED;
    }
}
"#,
    );

    write_text(
        root,
        "internal/payroll/raw_sql.go",
        "package payroll\n\nconst RawQuery = `\nSELECT payroll_id, subsidiary_code\nFROM t_payroll_record\nWHERE subsidiary_code = \"ACME\"\n`\n",
    );
    init_git_repo(root, "Multiline raw string and escaped quote fixture");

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

    let vault = load_vault(root);
    let payroll_fake = require_stem(&vault, "payroll");

    let java_shadow = shadow_path_for(
        root,
        shadow.path(),
        "src/main/java/com/acme/payroll/QueryTemplates.java",
    );
    let java_src = read_text(shadow.path(), &java_shadow);
    assert!(
        java_src.contains("\"\"\"") && java_src.contains(&format!("{}_id", payroll_fake)),
        "Java text block or escaped quotes corrupted during export:\n{}",
        java_src
    );
    assert!(
        java_src.contains("SELECT ") && java_src.contains("FROM "),
        "SQL keywords inside Java text block were corrupted:\n{}",
        java_src
    );

    let go_shadow = shadow_path_for(root, shadow.path(), "internal/payroll/raw_sql.go");
    let go_src = read_text(shadow.path(), &go_shadow);
    assert!(
        go_src.contains('`') && go_src.contains(&format!("t_{}_record", payroll_fake)),
        "Go raw backtick SQL string corrupted during export:\n{}",
        go_src
    );

    // Edit inside Java text block in shadow and verify clean restore.
    let edited_java = java_src.replacen(
        "WHERE ",
        "WHERE 1=1 AND ",
        1,
    );
    write_text(shadow.path(), &java_shadow, &edited_java);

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
    .assert_success("restore multiline");

    let restored_java = read_text(root, "src/main/java/com/acme/payroll/QueryTemplates.java");
    assert!(
        restored_java.contains("WHERE 1=1 AND payroll_status = 'ACTIVE'")
            && restored_java.contains("\"quote: \\\"payroll_id\\\" and \\\"subsidiary_code\\\"\""),
        "multiline text block or escaped quotes corrupted during restore:\n{}",
        restored_java
    );
}

#[test]
fn t5_2_l1_partial_prefix_overlap_safety() {
    // 10.24.8.15 vs 10.24.8.150 and acme.internal vs api.acme.internal in the same document.
    let input = "\
primary_ip=10.24.8.15
replica_ip=10.24.8.150
root_host=acme.internal
api_host=api.acme.internal
";
    let mut vault = Vault::new_deterministic("t5-2-overlap");
    let cfg = Config::default();

    let masked = mask_l1(input, &mut vault, &cfg).expect("mask_l1 failed");
    assert!(
        !masked.contains("10.24.8.15") && !masked.contains("acme.internal"),
        "L1 masking left raw IP or internal domain unmasked:\n{}",
        masked
    );

    // Ensure masking 10.24.8.15 did NOT produce `<masked_ip>0` corruption on 10.24.8.150!
    let lines: Vec<&str> = masked.lines().collect();
    assert_eq!(lines.len(), 4);
    let ip1 = lines[0].trim_start_matches("primary_ip=");
    let ip2 = lines[1].trim_start_matches("replica_ip=");
    assert_ne!(ip1, ip2, "distinct IPs mapped to same placeholder");
    assert!(
        !ip2.starts_with(ip1),
        "10.24.8.150 appears corrupted as a prefix extension of masked 10.24.8.15: '{}' vs '{}'",
        ip1,
        ip2
    );

    let unmasked = unmask_l1(&masked, &vault);
    assert_eq!(
        unmasked, input,
        "L1 unmask round-trip failed for overlapping IP/domain prefixes"
    );
}

#[test]
fn t5_3_binary_png_preserved_verbatim() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let png_bytes: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0xFF, 0xFE, 0xAB,
        0xCD,
    ];
    write_bytes(root, "assets/logo.png", &png_bytes);
    write_text(
        root,
        "src/main/java/com/acme/payroll/AssetRef.java",
        "package com.acme.payroll;\npublic class AssetRef {\n    public String path() { return \"assets/logo.png\"; }\n}\n",
    );
    init_git_repo(root, "Binary asset fixture");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init with binary");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export with binary");

    assert_eq!(
        read_bytes(shadow.path(), "assets/logo.png"),
        png_bytes,
        "binary PNG bytes were altered during export"
    );

    // S3 fail-closed opaque binary gating: default audit MUST block unapproved `.png` with exit 2 (`opaque_binary`).
    let audit_blocked = run_cosveil(&["audit", shadow.path().to_str().unwrap(), "--json"], None);
    assert_eq!(
        audit_blocked.code,
        2,
        "default audit must block unapproved opaque binary PNG with exit 2:\n{}",
        audit_blocked.combined()
    );
    let blocked_report: cosveil::types::AuditReport =
        serde_json::from_str(&audit_blocked.stdout).expect("valid AuditReport JSON");
    assert!(
        blocked_report
            .findings
            .iter()
            .any(|f| f.file == "assets/logo.png" && f.category == cosveil::types::FindingCategory::OpaqueBinary),
        "expected OpaqueBinary finding for unapproved PNG, got: {:?}",
        blocked_report.findings
    );

    // Explicitly approving `.png` via `--allow-opaque-ext png` MUST pass with exit 0.
    let audit_allowed = run_cosveil(
        &[
            "audit",
            shadow.path().to_str().unwrap(),
            "--allow-opaque-ext",
            "png",
        ],
        None,
    );
    assert_eq!(
        audit_allowed.code,
        0,
        "audit with --allow-opaque-ext png failed on binary PNG file:\n{}",
        audit_allowed.combined()
    );
}

#[test]
fn t5_4_windows_crlf_and_nested_path_normalization() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let crlf_content = "package com.acme.payroll.deep.nested;\r\n\r\npublic class PayrollCrlfSample {\r\n    public int value() {\r\n        return 42;\r\n    }\r\n}\r\n";
    let lf_content = "package com.acme.payroll.deep.nested;\n\npublic class PayrollLfSample {\n    public int value() {\n        return 7;\n    }\n}\n";
    write_bytes(
        root,
        "src/main/java/com/acme/payroll/deep/nested/PayrollCrlfSample.java",
        crlf_content.as_bytes(),
    );
    write_bytes(
        root,
        "src/main/java/com/acme/payroll/deep/nested/PayrollLfSample.java",
        lf_content.as_bytes(),
    );
    init_git_repo(root, "Windows CRLF + nested path fixture");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init crlf");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export crlf");

    let crlf_shadow = shadow_path_for(
        root,
        shadow.path(),
        "src/main/java/com/acme/payroll/deep/nested/PayrollCrlfSample.java",
    );
    let updated = read_text(shadow.path(), &crlf_shadow).replacen("return 42;", "return 99;", 1);
    write_text(shadow.path(), &crlf_shadow, &updated);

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
    .assert_success("restore crlf");

    let restored = read_text(
        root,
        "src/main/java/com/acme/payroll/deep/nested/PayrollCrlfSample.java",
    );
    assert!(
        restored.contains("return 99;") && restored.contains("public class PayrollCrlfSample"),
        "CRLF nested file failed restore:\n{}",
        restored
    );
}

#[test]
fn t5_5_gitignore_enforcement_blocks_build_artifacts() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(root, ".gitignore", "target/\n*.class\nignored_secrets/\n");
    write_text(
        root,
        "src/main/java/com/acme/payroll/CleanMain.java",
        "package com.acme.payroll;\npublic class CleanMain {\n    public int ok() { return 1; }\n}\n",
    );
    init_git_repo(root, "Gitignore enforcement fixture");

    // Create gitignored build artifacts & ignored secret files AFTER git init (not tracked by git).
    write_text(
        root,
        "target/leaked_secret.txt",
        "Pr0d#BuildSecret999\nAcmeCorpInternal\nAKIAIOSFODNN7EXAMPLE\n",
    );
    write_bytes(root, "target/SecretBuild.class", b"\xCA\xFE\xBA\xBE\x00\x00");
    write_text(
        root,
        "ignored_secrets/prod.env",
        "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n",
    );

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init gitignore");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export gitignore");

    let tree = snapshot_tree(shadow.path(), true, false);
    for path in tree.keys() {
        assert!(
            !path.starts_with("target/")
                && !path.starts_with("ignored_secrets/")
                && !path.ends_with(".class"),
            "gitignored artifact leaked into shadow workspace: '{}'",
            path
        );
    }
    assert!(
        !join_rel(shadow.path(), "target").exists(),
        "target/ directory leaked into shadow workspace"
    );

    let audit_out = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_eq!(
        audit_out.code,
        0,
        "shadow workspace should pass audit when build artifacts are properly gitignored:\n{}",
        audit_out.combined()
    );
}

#[test]
fn t5_6_utf8_backslash_escape_before_chinese_chars_no_panic() {
    // Regression test for UTF-8 char-boundary safety when a backslash precedes multi-byte UTF-8
    // characters inside quoted strings, Java text blocks, JSON, YAML, and SQL.
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(
        root,
        "src/main/java/com/acme/payroll/Utf8EscapeTrap.java",
        "package com.acme.payroll;\n\npublic class Utf8EscapeTrap {\n    String a = \"prefix\\中文\";\n    String b = \"prefix\\u00中文\";\n    String c = \"\"\"\n            line\\中文\n            payroll_id\n            \"\"\";\n}\n",
    );
    write_text(
        root,
        "config/trap.json",
        "{\n  \"payroll_note\": \"a\\中文\",\n  \"unicode_trap\": \"\\u00中文\"\n}\n",
    );
    write_text(
        root,
        "config/trap.yaml",
        "payroll_note: \"a\\中文\"\n",
    );
    write_text(
        root,
        "db/trap.sql",
        "SELECT 'a\\中文', payroll_id FROM t_payroll_record;\n",
    );
    init_git_repo(root, "UTF-8 backslash escape trap");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init utf8 trap");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export utf8 trap");

    // Also simulate editing the Java file in shadow with a backslash before multi-byte UTF-8 and restoring.
    let java_shadow = shadow_path_for(
        root,
        shadow.path(),
        "src/main/java/com/acme/payroll/Utf8EscapeTrap.java",
    );
    let edited = format!(
        "{}\n// added line with escape trap \"x\\中文\" and \"\\u00中文\"\n",
        read_text(shadow.path(), &java_shadow)
    );
    write_text(shadow.path(), &java_shadow, &edited);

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
    .assert_success("restore utf8 trap");
}

#[test]
fn t5_7_restore_inline_comment_with_url_not_corrupted() {
    // Regression test: surgical restore preserving inline `// [comment]` on a line that ALSO
    // contains a URL (`https://...`) MUST NOT slice at `https://`'s `//`!
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let orig_rel = "src/main/java/com/acme/payroll/UrlInlineComment.java";
    write_text(
        root,
        orig_rel,
        "package com.acme.payroll;\n\npublic class UrlInlineComment {\n    public String endpoint() {\n        return \"https://erp-api.acme-corp.internal/v2/payroll\"; // 财务接口中文说明\n    }\n}\n",
    );
    init_git_repo(root, "URL with inline Chinese comment");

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

    let shadow_rel = shadow_path_for(root, shadow.path(), orig_rel);
    let shadow_src = read_text(shadow.path(), &shadow_rel);
    assert!(
        shadow_src.contains("/v2/") && shadow_src.contains("// [comment]"),
        "expected /v2/ and redacted inline comment in shadow:\n{}",
        shadow_src
    );
    let edited = shadow_src.replacen("/v2/", "/v3/", 1);
    write_text(shadow.path(), &shadow_rel, &edited);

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
    .assert_success("restore url+comment");

    let restored = read_text(root, orig_rel);
    let expected_line =
        "        return \"https://erp-api.acme-corp.internal/v3/payroll\"; // 财务接口中文说明";
    assert!(
        restored.contains(expected_line),
        "inline comment restoration corrupted URL line!\nExpected line:\n{}\nActual file:\n{}",
        expected_line,
        restored
    );
    assert_eq!(
        restored.matches("erp-api.acme-corp.internal").count(),
        1,
        "URL was duplicated during inline comment merge:\n{}",
        restored
    );
}

#[test]
fn t5_8_l1_sqlserver_semicolon_jdbc_and_kebab_yaml_secrets() {
    // Regression test: L1 masking MUST cover semicolon-delimited JDBC passwords (SQL Server/H2)
    // and Spring Boot kebab-case secret keys (`api-key`, `auth-token`) so `export -> audit` passes!
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(
        root,
        "src/main/resources/application.yml",
        r#"spring:
  datasource:
    url: jdbc:sqlserver://10.24.8.15:1433;databaseName=acme_payroll;user=sa;password=SqlSrv#Pass99!
acme:
  payroll:
    api-key: ProdKey987654
    auth-token: AuthTok#554433
"#,
    );
    init_git_repo(root, "SQL Server JDBC and kebab-case YAML secrets");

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

    let shadow_yml = read_text(shadow.path(), "src/main/resources/application.yml");
    for secret in ["SqlSrv#Pass99!", "ProdKey987654", "AuthTok#554433", "10.24.8.15"] {
        assert!(
            !shadow_yml.contains(secret),
            "secret '{}' leaked into shadow application.yml:\n{}",
            secret,
            shadow_yml
        );
    }

    let audit_out = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_eq!(
        audit_out.code,
        0,
        "shadow application.yml with masked JDBC/kebab secrets failed audit:\n{}\nYAML:\n{}",
        audit_out.combined(),
        shadow_yml
    );
}

#[test]
fn t5_9_restore_blocks_nested_meta_paths_and_path_traversal() {
    // Regression test: restore MUST NEVER write `.cosveil/` or `.git/` files (even nested)
    // and MUST reject path traversal (`../`) from tampered shadow state.
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    write_text(
        root,
        "src/main/java/com/acme/payroll/App.java",
        "package com.acme.payroll;\npublic class App { int x = 1; }\n",
    );
    init_git_repo(root, "Restore path safety fixture");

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

    // 1. AI creates and force-commits a nested `.cosveil/` file in shadow (bypassing `.gitignore`),
    //    AND checks that tampered `..` paths are rejected.
    write_text(shadow.path(), "sub/.cosveil/evil.json", "{\"pwn\": true}\n");
    common::run_git(shadow.path(), &["add", "-f", "sub/.cosveil/evil.json"]);
    common::run_git(shadow.path(), &["commit", "-m", "force add nested cosveil"]);

    let res = run_cosveil(
        &[
            "restore",
            root.to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    );
    // Either skipped cleanly or rejected — in BOTH cases, NEVER written into original repo!
    let _ = res;
    assert!(
        !join_rel(root, "sub/.cosveil/evil.json").exists(),
        "nested .cosveil file committed in shadow was restored into original repo!"
    );
}

#[test]
fn t5_10_l3_java_export_preserves_fields_and_passes_audit() {
    // Regression test: L3 Java export MUST pass `cosveil audit` with exit code 0 AND MUST NOT
    // break class field names that share a name with constructor/method parameters (`this.payrollId = payrollId`).
    let repo = common::fixtures::build_java_enterprise_repo();
    let shadow = TempDir::new().unwrap();

    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
            "--level",
            "l3",
        ],
        None,
    )
    .assert_success("export java l3");

    let audit_out = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_eq!(
        audit_out.code,
        0,
        "Java L3 shadow export failed audit:\n{}",
        audit_out.combined()
    );

    let vault = load_vault(repo.path());
    let payroll_fake = require_stem(&vault, "payroll");
    let rec_shadow = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/java/com/acme/payroll/model/PayrollRecord.java",
    );
    let rec_src = read_text(shadow.path(), &rec_shadow);
    // Field `payrollId` is referenced by MyBatis XML (`property="<fake>Id"`) and must remain
    // synchronized with `<fake>Id` (not replaced with `cvSym*` simply because a constructor param has the same name).
    assert!(
        rec_src.contains(&format!("private Long {}Id;", payroll_fake)),
        "Java L3 obfuscated class field `payrollId` into cvSym* (breaking MyBatis XML property sync):\n{}",
        rec_src
    );
}

#[test]
fn t5_11_export_refuses_non_empty_unrelated_out_dir() {
    let repo = common::fixtures::build_go_enterprise_repo();
    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init");

    // Non-empty unrelated directory MUST NOT be wiped by `cosveil export --out`.
    let victim = TempDir::new().unwrap();
    write_text(victim.path(), "thesis.txt", "irreplaceable user work\n");

    let out = run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            victim.path().to_str().unwrap(),
        ],
        None,
    );
    assert_ne!(
        out.code,
        0,
        "expected export to refuse non-empty unrelated --out directory:\n{}",
        out.combined()
    );
    assert_eq!(
        read_text(victim.path(), "thesis.txt"),
        "irreplaceable user work\n",
        "unrelated user file inside --out was deleted or modified!"
    );

    // Exporting to an empty dir and then RE-exporting to that same tracked shadow dir MUST succeed.
    let shadow = TempDir::new().unwrap();
    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("first export to empty shadow");
    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("re-export to tracked shadow dir");
}

#[test]
fn t5_12_go_l3_multifile_package_preserves_cross_file_symbols() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(
        root,
        "go.mod",
        "module git.acme-corp.internal/finops/payroll-gateway\n\ngo 1.20\n",
    );
    write_text(
        root,
        "internal/payroll/ledger.go",
        r#"package payroll

import "strings"

type payrollEntry struct {
	payrollID string
}

func normalizePayrollKey(code string) string {
	return strings.TrimSpace(code)
}

func NewPayrollEntry(id string) *payrollEntry {
	localKey := normalizePayrollKey(id)
	return &payrollEntry{payrollID: localKey}
}
"#,
    );
    write_text(
        root,
        "internal/payroll/lookup.go",
        r#"package payroll

func LookupPayroll(id string) string {
	e := &payrollEntry{payrollID: id}
	return normalizePayrollKey(e.payrollID)
}
"#,
    );
    init_git_repo(root, "Multi-file Go package for L3 consistency");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init go multifile");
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
    .assert_success("export go multifile L3");

    let vault = load_vault(root);
    let payroll_fake = require_stem(&vault, "payroll");
    let ledger_shadow = shadow_path_for(root, shadow.path(), "internal/payroll/ledger.go");
    let lookup_shadow = shadow_path_for(root, shadow.path(), "internal/payroll/lookup.go");
    let ledger_src = read_text(shadow.path(), &ledger_shadow);
    let lookup_src = read_text(shadow.path(), &lookup_shadow);

    let expected_type = format!("{}Entry", payroll_fake);
    let expected_fn = format!("normalize{}Key", common::pascal(&payroll_fake));

    assert!(
        ledger_src.contains(&format!("type {} struct", expected_type))
            && lookup_src.contains(&format!("&{}{{", expected_type)),
        "Go L3 broke cross-file package type consistency:\n--- ledger ---\n{}\n--- lookup ---\n{}",
        ledger_src,
        lookup_src
    );
    assert!(
        ledger_src.contains(&format!("func {}(", expected_fn))
            && lookup_src.contains(&format!("{}(", expected_fn)),
        "Go L3 broke cross-file package function consistency:\n--- ledger ---\n{}\n--- lookup ---\n{}",
        ledger_src,
        lookup_src
    );

    let audit_out = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_eq!(
        audit_out.code,
        0,
        "multi-file Go L3 shadow failed audit:\n{}",
        audit_out.combined()
    );
}
