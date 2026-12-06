mod common;

use common::fixtures::{build_go_enterprise_repo, build_java_enterprise_repo};
use common::{git_commit_messages, run_cosveil, snapshot_tree, write_text};
use cosveil::types::{AuditReport, FindingCategory};
use tempfile::TempDir;

/// Create a minimal verified-clean shadow workspace (no secrets, no CJK, no unknown vocab,
/// only standard Java/Go/English tokens + valid CoSVeil synthetic fake stem + L1 placeholders).
fn create_clean_shadow_fixture() -> TempDir {
    let dir = TempDir::new().unwrap();
    write_text(
        dir.path(),
        "src/main/java/com/velrik/ServiceHandler.java",
        r#"package com.velrik;

import java.util.List;

public class ServiceHandler {
    private static final String ENDPOINT = "https://svc-000123.example.test/api/v1/velrik";
    private static final String TOKEN = "COSVEIL_SECRET_000123";
    private static final String CONTACT = "user000123@example.invalid";
    private static final String HOST = "198.51.100.12";

    public int countItems(List<String> items) {
        return items == null ? 0 : items.size();
    }
}
"#,
    );
    let out = run_cosveil(&["audit", dir.path().to_str().unwrap(), "--json"], None);
    assert_eq!(
        out.code,
        0,
        "baseline clean shadow fixture unexpectedly failed audit:\n{}",
        out.combined()
    );
    dir
}

fn run_audit_json(shadow_dir: &std::path::Path) -> (i32, AuditReport, String) {
    let out = run_cosveil(&["audit", shadow_dir.to_str().unwrap(), "--json"], None);
    let report: AuditReport = serde_json::from_str(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse `cosveil audit --json` output as AuditReport: {}\n{}",
            e,
            out.combined()
        )
    });
    (out.code, report, out.combined())
}

#[test]
fn t4_1_and_t4_2_zero_vault_and_sensitive_data_leakage_in_shadow() {
    let forbidden_java = [
        "Pr0d#AcMe!P@y9941",
        "sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c",
        "whsec_7xK9mP2qR5vW8yZ1aB4cD6eF0gH3jL5n",
        "10.24.8.15",
        "acme-corp.internal",
        "jira.acme-corp.internal",
        "nexus.acme-corp.internal",
        "zhang.wei@acme-corp.com",
        "finops-oncall@acme-corp.com",
        "payroll",
        "subsidiary",
        "acme",
    ];
    let forbidden_go = [
        "S3cr3tP@ss2026",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "10.24.8.15",
        "10.24.8.20",
        "acme-corp.internal",
        "sre-payroll@acme-corp.com",
        "payroll-alerts@acme-corp.com",
        "payroll",
        "subsidiary",
        "acme",
    ];

    let check_repo = |label: &str, repo: TempDir, forbidden: &[&str]| {
        run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init");

        for level in ["l2", "l3"] {
            let shadow = TempDir::new().unwrap();
            run_cosveil(
                &[
                    "export",
                    repo.path().to_str().unwrap(),
                    "--out",
                    shadow.path().to_str().unwrap(),
                    "--level",
                    level,
                ],
                None,
            )
            .assert_success(&format!("export {} {}", label, level));

            // T4.1: ZERO metadata leakage (.cosveil/, vault.json, shadow-state.json)
            let tree = snapshot_tree(shadow.path(), true, false);
            for path in tree.keys() {
                let lower = path.to_ascii_lowercase();
                assert!(
                    !lower.contains(".cosveil")
                        && !lower.ends_with("vault.json")
                        && !lower.ends_with("shadow-state.json"),
                    "[{} {}] metadata file leaked into shadow workspace: '{}'",
                    label,
                    level,
                    path
                );
            }

            // Shadow git history MUST contain exactly 1 clean baseline commit (no original commit messages).
            let shadow_msgs = git_commit_messages(shadow.path());
            assert_eq!(
                shadow_msgs.len(),
                1,
                "[{} {}] shadow workspace must have exactly 1 baseline commit, got: {:?}",
                label,
                level,
                shadow_msgs
            );
            assert!(
                !shadow_msgs[0].to_ascii_lowercase().contains("acme")
                    && !shadow_msgs[0].to_ascii_lowercase().contains("payroll"),
                "[{} {}] shadow baseline commit message leaked original repo terms: {:?}",
                label,
                level,
                shadow_msgs
            );

            // T4.2: ZERO original secrets, IPs, internal domains, emails, or mapped stems in paths or contents.
            let orig_repo_str = repo.path().to_string_lossy().to_ascii_lowercase();
            for (path, bytes) in &tree {
                let path_lower = path.to_ascii_lowercase();
                let text = String::from_utf8_lossy(bytes);
                let text_lower = text.to_ascii_lowercase();

                assert!(
                    !text_lower.contains(&orig_repo_str),
                    "[{} {}] original absolute repo path leaked inside '{}'",
                    label,
                    level,
                    path
                );

                for secret in forbidden {
                    let s_lower = secret.to_ascii_lowercase();
                    assert!(
                        !path_lower.contains(&s_lower),
                        "[{} {}] forbidden token '{}' leaked in shadow path '{}'",
                        label,
                        level,
                        secret,
                        path
                    );
                    assert!(
                        !text_lower.contains(&s_lower),
                        "[{} {}] forbidden token '{}' leaked in shadow file '{}':\n{}",
                        label,
                        level,
                        secret,
                        path,
                        text
                    );
                }
            }
        }
    };
    std::thread::scope(|s| {
        s.spawn(|| check_repo("java", build_java_enterprise_repo(), &forbidden_java));
        check_repo("go", build_go_enterprise_repo(), &forbidden_go);
    });
}

#[test]
fn t4_3_audit_detects_high_entropy_secret() {
    let dir = create_clean_shadow_fixture();
    write_text(
        dir.path(),
        "config/app.yml",
        "service:\n  api_key: \"k9X#mP2vQ8nL4wR7tY1zB5cF0jH3dG6sA9uE2iO8\"\n",
    );
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(code, 2, "expected exit code 2 for high-entropy secret:\n{}", raw);
    assert!(!report.passed);
    assert!(report.risk_score > 0);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::HighEntropySecret),
        "expected HighEntropySecret finding, got: {:?}",
        report.findings
    );
}

#[test]
fn t4_4_audit_detects_aws_key() {
    let dir = create_clean_shadow_fixture();
    write_text(
        dir.path(),
        "config/cloud.env",
        "CLOUD_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE\n",
    );
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(code, 2, "expected exit code 2 for AWS key:\n{}", raw);
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::AwsKey),
        "expected AwsKey finding, got: {:?}",
        report.findings
    );
}

#[test]
fn t4_5_audit_detects_jwt_token() {
    let dir = create_clean_shadow_fixture();
    write_text(
        dir.path(),
        "config/auth.properties",
        "auth.header=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n",
    );
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(code, 2, "expected exit code 2 for JWT:\n{}", raw);
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::JwtToken),
        "expected JwtToken finding, got: {:?}",
        report.findings
    );
}

#[test]
fn t4_6_audit_detects_pem_private_key() {
    let dir = create_clean_shadow_fixture();
    write_text(
        dir.path(),
        "config/signing.pem",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestkeydata\n-----END RSA PRIVATE KEY-----\n",
    );
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(code, 2, "expected exit code 2 for PEM private key:\n{}", raw);
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::PrivateKey),
        "expected PrivateKey finding, got: {:?}",
        report.findings
    );
}

#[test]
fn t4_7_audit_detects_jdbc_dsn_credentials() {
    let dir = create_clean_shadow_fixture();
    write_text(
        dir.path(),
        "config/db.yml",
        "datasource:\n  url: \"jdbc:postgresql://198.51.100.9:5432/appdb?user=admin&password=MySecretPassword123!\"\n",
    );
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(code, 2, "expected exit code 2 for JDBC credentials:\n{}", raw);
    assert!(!report.passed);
    assert!(
        report.findings.iter().any(|f| {
            f.category == FindingCategory::ConnectionSecret
                || f.category == FindingCategory::HighEntropySecret
        }),
        "expected ConnectionSecret finding, got: {:?}",
        report.findings
    );
}

#[test]
fn t4_8_audit_detects_email_address() {
    let dir = create_clean_shadow_fixture();
    write_text(
        dir.path(),
        "README.md",
        "Contact owner: alice.chen@secret-bank.com\n",
    );
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(code, 2, "expected exit code 2 for email:\n{}", raw);
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::EmailAddress),
        "expected EmailAddress finding, got: {:?}",
        report.findings
    );
}

#[test]
fn t4_9_audit_detects_rfc1918_private_ips() {
    for ip in ["10.24.8.15", "172.16.42.9", "192.168.100.55"] {
        let dir = create_clean_shadow_fixture();
        write_text(dir.path(), "config/net.yml", &format!("host: \"{}\"\n", ip));
        let (code, report, raw) = run_audit_json(dir.path());
        assert_eq!(
            code, 2,
            "expected exit code 2 for RFC1918 IP '{}':\n{}",
            ip, raw
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::InternalIp),
            "expected InternalIp finding for '{}', got: {:?}",
            ip,
            report.findings
        );
    }
}

#[test]
fn t4_10_audit_detects_internal_domain_and_local_path() {
    // Internal domain
    {
        let dir = create_clean_shadow_fixture();
        write_text(
            dir.path(),
            "config/links.md",
            "Tracker: https://jira.acme-corp.internal/browse/OPS-1\n",
        );
        let (code, report, raw) = run_audit_json(dir.path());
        assert_eq!(code, 2, "expected exit code 2 for internal domain:\n{}", raw);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::InternalDomain),
            "expected InternalDomain finding, got: {:?}",
            report.findings
        );
    }

    // Local OS path (Windows and Unix)
    for local_path in [r"C:\Users\jdoe\work\secret-core", "/Users/jdoe/work/secret-core"] {
        let dir = create_clean_shadow_fixture();
        write_text(
            dir.path(),
            "config/paths.properties",
            &format!("repo.dir={}\n", local_path),
        );
        let (code, report, raw) = run_audit_json(dir.path());
        assert_eq!(
            code, 2,
            "expected exit code 2 for local path '{}':\n{}",
            local_path, raw
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::LocalPath),
            "expected LocalPath finding for '{}', got: {:?}",
            local_path,
            report.findings
        );
    }
}

#[test]
fn t4_11_audit_detects_cjk_comment_and_string() {
    let dir = create_clean_shadow_fixture();
    write_text(
        dir.path(),
        "src/main/java/com/velrik/ExtraCheck.java",
        "package com.velrik;\n// 内部发薪逻辑，禁止外泄\npublic class ExtraCheck {\n    String msg = \"内部异常\";\n}\n",
    );
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(code, 2, "expected exit code 2 for CJK text:\n{}", raw);
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::NonAsciiText),
        "expected NonAsciiText finding, got: {:?}",
        report.findings
    );
}

#[test]
fn t4_12_audit_detects_vault_and_shadow_state_leak() {
    // Case A: `.cosveil/vault.json` planted inside shadow dir
    {
        let dir = create_clean_shadow_fixture();
        write_text(dir.path(), ".cosveil/vault.json", "{\"schema_version\": 1}\n");
        let (code, report, raw) = run_audit_json(dir.path());
        assert_eq!(code, 2, "expected exit code 2 for .cosveil/vault.json leak:\n{}", raw);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::VaultLeak),
            "expected VaultLeak finding, got: {:?}",
            report.findings
        );
    }

    // Case B: bare `shadow-state.json` planted at root
    {
        let dir = create_clean_shadow_fixture();
        write_text(dir.path(), "shadow-state.json", "{\"schema_version\": 1}\n");
        let (code, report, raw) = run_audit_json(dir.path());
        assert_eq!(code, 2, "expected exit code 2 for shadow-state.json leak:\n{}", raw);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::VaultLeak),
            "expected VaultLeak finding for shadow-state.json, got: {:?}",
            report.findings
        );
    }
}

#[test]
fn t4_13_audit_detects_unmapped_unknown_business_vocabulary() {
    let dir = create_clean_shadow_fixture();
    write_text(
        dir.path(),
        "src/main/java/com/velrik/UnmappedLeak.java",
        r#"package com.velrik;

public class UnmappedLeak {
    public String routeToAcmePay() {
        return "ZhenXinLedger";
    }
}
"#,
    );
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(
        code, 2,
        "expected exit code 2 for unmapped business vocabulary (AcmePay / ZhenXinLedger):\n{}",
        raw
    );
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::UnknownVocabulary),
        "expected UnknownVocabulary finding, got: {:?}",
        report.findings
    );
    let vocab_joined: String = report
        .unknown_vocabulary
        .iter()
        .cloned()
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        vocab_joined.contains("acme")
            || vocab_joined.contains("acmepay")
            || vocab_joined.contains("zhenxin")
            || vocab_joined.contains("zhen"),
        "expected unknown_vocabulary set to capture unmapped company terms, got: {:?}",
        report.unknown_vocabulary
    );
}

#[test]
fn t4_14_audit_clean_java_and_go_shadow_exits_zero() {
    for (label, repo) in [
        ("java", build_java_enterprise_repo()),
        ("go", build_go_enterprise_repo()),
    ] {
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

        // Verify both human-readable text output and --json output return exit code 0.
        let text_out = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
        assert_eq!(
            text_out.code,
            0,
            "[{}] clean shadow failed text audit:\n{}",
            label,
            text_out.combined()
        );

        let (json_code, report, raw) = run_audit_json(shadow.path());
        assert_eq!(
            json_code, 0,
            "[{}] clean shadow failed JSON audit:\n{}",
            label, raw
        );
        assert!(report.passed, "[{}] report.passed must be true", label);
        assert!(
            report.findings.is_empty(),
            "[{}] clean shadow had false-positive findings: {:?}",
            label,
            report.findings
        );
        assert_eq!(report.risk_score, 0);
    }
}

#[test]
fn t4_15_audit_detects_high_entropy_secret_inside_multiline_go_raw_string() {
    let dir = create_clean_shadow_fixture();
    write_text(
        dir.path(),
        "internal/velrik/raw_secret.go",
        "package velrik\n\nconst rawBlock = `\nheader: k9X#mP2vQ8nL4wR7tY1zB5cF0jH3dG6sA9uE2iO8\n`\n",
    );
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(
        code, 2,
        "expected exit code 2 for high-entropy secret inside multiline Go raw backtick string:\n{}",
        raw
    );
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::HighEntropySecret),
        "expected HighEntropySecret finding inside multiline Go raw string, got: {:?}",
        report.findings
    );
}

#[test]
fn t4_16_audit_detects_cjk_filename() {
    let dir = create_clean_shadow_fixture();
    write_text(dir.path(), "docs/薪酬说明.md", "clean ascii notes\n");
    let (code, report, raw) = run_audit_json(dir.path());
    assert_eq!(
        code, 2,
        "expected exit code 2 for non-ASCII/CJK filename:\n{}",
        raw
    );
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::NonAsciiText),
        "expected NonAsciiText finding for CJK filename, got: {:?}",
        report.findings
    );
}
