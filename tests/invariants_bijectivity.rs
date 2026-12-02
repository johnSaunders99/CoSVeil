mod common;

use common::fixtures::{build_go_enterprise_repo, build_java_enterprise_repo};
use common::{
    assert_vault_strictly_bijective, git_commit_all, init_git_repo, load_vault, pascal, read_text,
    require_stem, run_cosveil, shadow_path_for, snapshot_tree, write_text,
};
use cosveil::config::Config;
use cosveil::lang::wordlists;
use cosveil::stemmer::{forward_map_identifier, reverse_map_identifier};
use cosveil::vault::Vault;
use std::collections::BTreeSet;
use tempfile::TempDir;

#[test]
fn t1_1_repeated_export_determinism() {
    let repo = build_java_enterprise_repo();
    let shadow_a = TempDir::new().unwrap();
    let shadow_b = TempDir::new().unwrap();

    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init");

    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow_a.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export A");

    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow_b.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export B");

    let tree_a = snapshot_tree(shadow_a.path(), true, false);
    let tree_b = snapshot_tree(shadow_b.path(), true, false);
    assert!(!tree_a.is_empty(), "shadow export must not be empty");
    assert_eq!(
        tree_a.keys().collect::<Vec<_>>(),
        tree_b.keys().collect::<Vec<_>>(),
        "repeated exports produced different file paths"
    );
    for (path, bytes_a) in &tree_a {
        let bytes_b = tree_b.get(path).unwrap();
        assert_eq!(
            bytes_a, bytes_b,
            "repeated exports produced non-deterministic content for '{}'",
            path
        );
    }
}

#[test]
fn t1_2_reinit_preserves_mappings_and_gitignore_idempotent() {
    let repo = build_java_enterprise_repo();

    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("first init");
    let vault_first = load_vault(repo.path());
    assert!(
        !vault_first.stems.is_empty(),
        "first init must discover domain stems"
    );

    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("second init");
    let vault_second = load_vault(repo.path());

    assert_eq!(
        vault_first.seed_hex, vault_second.seed_hex,
        "re-running init must preserve vault seed"
    );
    assert_eq!(
        vault_first.stems.forward, vault_second.stems.forward,
        "re-running init must preserve existing stem mappings"
    );
    assert_eq!(
        vault_first.l1_tokens.forward, vault_second.l1_tokens.forward,
        "re-running init must preserve existing L1 mappings"
    );

    let gitignore = read_text(repo.path(), ".gitignore");
    let cosveil_entries = gitignore
        .lines()
        .filter(|l| l.trim() == ".cosveil/" || l.trim() == ".cosveil")
        .count();
    assert_eq!(
        cosveil_entries, 1,
        "expected exactly one .cosveil/ entry in .gitignore after repeated init, got:\n{}",
        gitignore
    );
}

#[test]
fn t1_3_incremental_new_stem_preserves_existing_mappings() {
    let repo = build_java_enterprise_repo();
    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("initial init");
    let vault_before = load_vault(repo.path());
    let payroll_before = require_stem(&vault_before, "payroll");
    let subsidiary_before = require_stem(&vault_before, "subsidiary");

    // Add a brand-new domain concept (`Remittance`) after initial init.
    write_text(
        repo.path(),
        "src/main/java/com/acme/payroll/service/RemittanceDispatcher.java",
        r#"package com.acme.payroll.service;

public class RemittanceDispatcher {
    public String buildRemittanceVoucher(String remittanceRef) {
        return "REM-" + remittanceRef;
    }
}
"#,
    );
    git_commit_all(repo.path(), "Add RemittanceDispatcher");

    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("incremental init");
    let vault_after = load_vault(repo.path());
    assert_vault_strictly_bijective(&vault_after);

    assert_eq!(
        require_stem(&vault_after, "payroll"),
        payroll_before,
        "existing stem 'payroll' changed after incremental init"
    );
    assert_eq!(
        require_stem(&vault_after, "subsidiary"),
        subsidiary_before,
        "existing stem 'subsidiary' changed after incremental init"
    );
    let remittance_fake = require_stem(&vault_after, "remittance");
    assert_ne!(remittance_fake, payroll_before);
    assert_ne!(remittance_fake, subsidiary_before);
}

#[test]
fn t1_4_global_vault_bijectivity_java_and_go() {
    for repo in [build_java_enterprise_repo(), build_go_enterprise_repo()] {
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
        assert_vault_strictly_bijective(&vault);
        assert!(!vault.stems.is_empty(), "expected non-empty stem map");
        assert!(!vault.l1_tokens.is_empty(), "expected non-empty L1 map");
        assert!(!vault.paths.is_empty(), "expected non-empty path map");
    }
}

#[test]
fn t1_5_fake_vs_existing_repo_token_collision_rejection() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Seed the fixture with real identifiers colliding with the synthetic pool + classic fake words.
    let pool = wordlists::synthetic_fake_stem_pool();
    let mut pre_existing: Vec<String> = pool
        .iter()
        .take(20)
        .map(|s| s.to_string())
        .collect();
    for extra in ["alpha", "beta", "gamma", "delta", "org1", "module1"] {
        pre_existing.push(extra.to_string());
    }

    let mut fields = String::new();
    for tok in &pre_existing {
        fields.push_str(&format!("    private String {}Value;\n", tok));
    }

    write_text(
        root,
        "src/main/java/com/acme/payroll/CollisionGuard.java",
        &format!(
            "package com.acme.payroll;\n\npublic class CollisionGuard {{\n{}\n    private String payrollLedger;\n    private String subsidiaryAccount;\n}}\n",
            fields
        ),
    );
    init_git_repo(root, "Collision guard fixture");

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
    assert_vault_strictly_bijective(&vault);

    let pre_existing_set: BTreeSet<String> = pre_existing.iter().cloned().collect();
    for (orig, fake) in &vault.stems.forward {
        assert!(
            !pre_existing_set.contains(fake),
            "fake stem '{}' assigned to '{}' collides with pre-existing repo token!",
            fake,
            orig
        );
        let fake_plural = format!("{}s", fake);
        assert!(
            !pre_existing_set.contains(&fake_plural),
            "fake stem plural '{}' for '{}' collides with pre-existing repo token!",
            fake_plural,
            orig
        );
    }
}

#[test]
fn t1_6_fake_vs_english_keyword_stdlib_collision_rejection() {
    let reserved = wordlists::reserved_words_set(&BTreeSet::new());

    for repo in [build_java_enterprise_repo(), build_go_enterprise_repo()] {
        run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init");
        let vault = load_vault(repo.path());
        for (orig, fake) in &vault.stems.forward {
            assert!(
                !wordlists::is_java_stdlib_or_keyword(fake),
                "fake '{}' for '{}' collides with Java stdlib/keyword",
                fake,
                orig
            );
            assert!(
                !wordlists::is_go_stdlib_or_keyword(fake),
                "fake '{}' for '{}' collides with Go stdlib/keyword",
                fake,
                orig
            );
            assert!(
                !wordlists::is_known_english_or_programming(fake),
                "fake '{}' for '{}' collides with English/programming word",
                fake,
                orig
            );
            assert!(
                !reserved.contains(fake),
                "fake '{}' for '{}' collides with reserved_words_set",
                fake,
                orig
            );
        }
    }
}

#[test]
fn t1_7_invalid_config_glossary_rejected_fail_fast() {
    // Case A: duplicate target fake stem for two originals
    {
        let repo = build_java_enterprise_repo();
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("payroll".to_string(), "xenvik".to_string());
        cfg.stem_glossary
            .insert("subsidiary".to_string(), "xenvik".to_string());
        cfg.save(repo.path()).unwrap();

        let out = run_cosveil(&["init", repo.path().to_str().unwrap()], None);
        assert_ne!(
            out.code,
            0,
            "duplicate glossary target must fail fast, got success:\n{}",
            out.combined()
        );
    }

    // Case B: fake stem collides with reserved keyword (`string`)
    {
        let repo = build_java_enterprise_repo();
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("payroll".to_string(), "string".to_string());
        cfg.save(repo.path()).unwrap();

        let out = run_cosveil(&["init", repo.path().to_str().unwrap()], None);
        assert_ne!(
            out.code,
            0,
            "reserved keyword glossary target must fail fast, got success:\n{}",
            out.combined()
        );
    }

    // Case C: plural collision (`velrik` vs `velriks`)
    {
        let repo = build_java_enterprise_repo();
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("payroll".to_string(), "velrik".to_string());
        cfg.stem_glossary
            .insert("subsidiary".to_string(), "velriks".to_string());
        cfg.save(repo.path()).unwrap();

        let out = run_cosveil(&["init", repo.path().to_str().unwrap()], None);
        assert_ne!(
            out.code,
            0,
            "plural glossary collision must fail fast, got success:\n{}",
            out.combined()
        );
    }
}

#[test]
fn t1_8_token_boundary_and_prefix_overlap_safety() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(
        root,
        "src/main/java/com/acme/payroll/BoundaryCheck.java",
        r#"package com.acme.payroll;

public class BoundaryCheck {
    private String acmeClient;
    private String acmePayGateway;
    private String payrollBatch;
    private String payrollTaxRate;

    // Benign English words that share raw substrings with short stems must NEVER be corrupted.
    private String displayMode = "strategy";
    private String durationIterator = "repay";

    public String describe() {
        return acmeClient + acmePayGateway + payrollBatch + payrollTaxRate + displayMode + durationIterator;
    }
}
"#,
    );
    init_git_repo(root, "Boundary check fixture");

    // Pin overlapping business stems (`acme`, `acmepay`, `payroll`, `payrolltax`) after git init so
    // `.cosveil/config.toml` is not committed as a tracked Git file.
    let mut cfg = Config::default();
    cfg.stem_glossary
        .insert("acme".to_string(), "kestrel".to_string());
    cfg.stem_glossary
        .insert("acmepay".to_string(), "torvalk".to_string());
    cfg.stem_glossary
        .insert("payroll".to_string(), "velrik".to_string());
    cfg.stem_glossary
        .insert("payrolltax".to_string(), "nalvok".to_string());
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

    let shadow_rel = shadow_path_for(
        root,
        shadow.path(),
        "src/main/java/com/acme/payroll/BoundaryCheck.java",
    );
    let shadow_src = read_text(shadow.path(), &shadow_rel);

    assert!(
        shadow_src.contains("displayMode")
            && shadow_src.contains("\"strategy\"")
            && shadow_src.contains("durationIterator")
            && shadow_src.contains("\"repay\""),
        "unrelated English words were corrupted by substring replacement:\n{}",
        shadow_src
    );
    assert!(
        !shadow_src.to_ascii_lowercase().contains("payroll"),
        "residual 'payroll' leaked in shadow:\n{}",
        shadow_src
    );
    assert!(
        !shadow_src.to_ascii_lowercase().contains("acme"),
        "residual 'acme' leaked in shadow:\n{}",
        shadow_src
    );
}

#[test]
fn t1_9_casing_delimiter_and_acronym_matrix() {
    let mut vault = Vault::new_deterministic("t1-9-casing-seed");
    let forbidden = BTreeSet::new();
    vault
        .register_pinned_stem("payroll", "velrik", Some("payrolls"), &forbidden)
        .unwrap();

    let cases = [
        ("PayrollService", "VelrikService"),
        ("payrollService", "velrikService"),
        ("payroll_service", "velrik_service"),
        ("PAYROLL_SERVICE", "VELRIK_SERVICE"),
        ("payroll-service", "velrik-service"),
        ("Payroll", "Velrik"),
        ("payroll", "velrik"),
        ("PAYROLL", "VELRIK"),
        ("PayrollID", "VelrikID"),
        ("PayrollDTO", "VelrikDTO"),
        ("HTTPPayrollClient", "HTTPVelrikClient"),
        ("getPayrollURL", "getVelrikURL"),
        ("XMLPayrollParser", "XMLVelrikParser"),
        ("isPayrollOK", "isVelrikOK"),
    ];

    for (orig, expected_shadow) in cases {
        let fwd = forward_map_identifier(orig, &vault, false);
        assert_eq!(
            fwd, expected_shadow,
            "forward casing/acronym mismatch for '{}'",
            orig
        );
        let rev = reverse_map_identifier(&fwd, &vault, false);
        assert_eq!(
            rev, orig,
            "reverse round-trip mismatch for '{}' (shadow='{}')",
            orig, fwd
        );
    }
}

#[test]
fn t1_10_singular_plural_morphology_matrix() {
    let mut vault = Vault::new_deterministic("t1-10-plural-seed");
    let forbidden = BTreeSet::new();
    vault
        .register_pinned_stem("payroll", "velrik", Some("payrolls"), &forbidden)
        .unwrap();
    vault
        .register_pinned_stem("subsidiary", "torvek", Some("subsidiaries"), &forbidden)
        .unwrap();
    vault
        .register_pinned_stem("bonus", "nalvor", Some("bonuses"), &forbidden)
        .unwrap();

    let cases = [
        ("payroll", "velrik"),
        ("payrolls", "velriks"),
        ("Payroll", "Velrik"),
        ("Payrolls", "Velriks"),
        ("PAYROLLS", "VELRIKS"),
        ("getPayrolls", "getVelriks"),
        ("list_payrolls", "list_velriks"),
        ("subsidiary", "torvek"),
        ("subsidiaries", "torveks"),
        ("Subsidiaries", "Torveks"),
        ("getSubsidiariesByPayroll", "getTorveksByVelrik"),
        ("fetchAllPayrollsBySubsidiary", "fetchAllVelriksByTorvek"),
        ("bonuses", "nalvors"),
        ("calculateBonuses", "calculateNalvors"),
    ];

    for (orig, expected_shadow) in cases {
        let fwd = forward_map_identifier(orig, &vault, false);
        assert_eq!(
            fwd, expected_shadow,
            "forward plural mismatch for '{}'",
            orig
        );
        let rev = reverse_map_identifier(&fwd, &vault, false);
        assert_eq!(
            rev, orig,
            "reverse plural round-trip mismatch for '{}' (shadow='{}')",
            orig, fwd
        );
    }
}

#[test]
fn t1_11_go_visibility_and_stdlib_invariant() {
    let repo = build_go_enterprise_repo();
    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("go init");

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
        .assert_success(&format!("go export {}", level));

        let vault = load_vault(repo.path());
        let payroll_fake = require_stem(&vault, "payroll");
        let sub_fake = require_stem(&vault, "subsidiary");
        let ledger_shadow_path =
            shadow_path_for(repo.path(), shadow.path(), "internal/payroll/ledger.go");
        let ledger_src = read_text(shadow.path(), &ledger_shadow_path);

        // Package name must remain a valid lowercase Go identifier.
        assert!(
            ledger_src.contains(&format!("package {}", payroll_fake)),
            "[{}] expected lowercase Go package 'package {}' in:\n{}",
            level,
            payroll_fake,
            ledger_src
        );

        // Go stdlib imports MUST remain 100% untouched.
        for stdlib_imp in [
            "\"context\"",
            "\"database/sql\"",
            "\"encoding/json\"",
            "\"errors\"",
            "\"fmt\"",
            "\"net/http\"",
            "\"strings\"",
            "\"sync\"",
            "\"time\"",
        ] {
            assert!(
                ledger_src.contains(stdlib_imp),
                "[{}] Go stdlib import {} was mutated!\n{}",
                level,
                stdlib_imp,
                ledger_src
            );
        }

        // Exported symbols MUST start with uppercase ASCII letter.
        let payroll_pascal = pascal(&payroll_fake);
        let sub_pascal = pascal(&sub_fake);
        assert!(
            ledger_src.contains(&format!("type {}Ledger struct", payroll_pascal))
                || ledger_src.contains(&format!("type {}", payroll_pascal)),
            "[{}] exported struct PayrollLedger must preserve uppercase visibility:\n{}",
            level,
            ledger_src
        );
        assert!(
            ledger_src.contains(&format!("{}ID", payroll_pascal)),
            "[{}] exported field PayrollID must stay uppercase + preserve ID acronym:\n{}",
            level,
            ledger_src
        );
        assert!(
            ledger_src.contains(&format!("{}Code", sub_pascal)),
            "[{}] exported field SubsidiaryCode must stay uppercase:\n{}",
            level,
            ledger_src
        );

        // Struct tags must synchronize cleanly with mapped stems.
        assert!(
            ledger_src.contains(&format!(
                "`json:\"{}_id\" db:\"{}_id\"`",
                payroll_fake, payroll_fake
            )),
            "[{}] Go struct tag json/db did not sync for payroll_id:\n{}",
            level,
            ledger_src
        );

        // Unexported declarations MUST start with lowercase ASCII letter (no accidental export!).
        for line in ledger_src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("func ") {
                if rest.starts_with('(') {
                    // Method — skip receiver check here
                    continue;
                }
                let fn_name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if fn_name.contains("normalize") || fn_name.starts_with("cvSym") {
                    assert!(
                        fn_name
                            .as_bytes()
                            .first()
                            .map_or(false, |b| b.is_ascii_lowercase()),
                        "[{}] unexported Go function '{}' became exported!",
                        level,
                        fn_name
                    );
                }
            }
        }

        // Verify go.mod third-party dependency untouched & internal module path synced with main.go.
        let go_mod = read_text(shadow.path(), "go.mod");
        assert!(
            go_mod.contains("gopkg.in/yaml.v3 v3.0.1"),
            "[{}] public Go dependency gopkg.in/yaml.v3 was mutated:\n{}",
            level,
            go_mod
        );
        let mod_path = go_mod
            .lines()
            .find_map(|l| l.trim().strip_prefix("module "))
            .expect("missing module declaration in shadow go.mod")
            .trim();
        let main_shadow_path =
            shadow_path_for(repo.path(), shadow.path(), "cmd/payroll-server/main.go");
        let main_src = read_text(shadow.path(), &main_shadow_path);
        let expected_internal_import = format!("\"{}/internal/{}\"", mod_path, payroll_fake);
        assert!(
            main_src.contains(&expected_internal_import),
            "[{}] main.go internal import not synced with go.mod ({}):\n{}",
            level,
            expected_internal_import,
            main_src
        );
    }
}

#[test]
fn t1_12_java_class_filename_package_config_sync() {
    let repo = build_java_enterprise_repo();
    let shadow = TempDir::new().unwrap();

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

    let vault = load_vault(repo.path());
    let acme_fake = require_stem(&vault, "acme");
    let payroll_fake = require_stem(&vault, "payroll");
    let payroll_pascal = pascal(&payroll_fake);

    // 1. Directory & filename sync
    let ctrl_shadow = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/java/com/acme/payroll/controller/PayrollController.java",
    );
    let expected_ctrl_path = format!(
        "src/main/java/com/{}/{}/controller/{}Controller.java",
        acme_fake, payroll_fake, payroll_pascal
    );
    assert_eq!(
        ctrl_shadow, expected_ctrl_path,
        "Java directory/filename not synchronized with mapped stems"
    );

    // 2. Package declaration, public class name, constructor, and internal imports
    let ctrl_src = read_text(shadow.path(), &ctrl_shadow);
    assert!(
        ctrl_src.contains(&format!("package com.{}.{}.controller;", acme_fake, payroll_fake)),
        "Java package declaration out of sync:\n{}",
        ctrl_src
    );
    assert!(
        ctrl_src.contains(&format!("public class {}Controller", payroll_pascal)),
        "Java public class name out of sync with filename:\n{}",
        ctrl_src
    );
    assert!(
        ctrl_src.contains(&format!("public {}Controller(", payroll_pascal)),
        "Java constructor name out of sync with class name:\n{}",
        ctrl_src
    );
    assert!(
        ctrl_src.contains(&format!(
            "import com.{}.{}.service.{}Service;",
            acme_fake, payroll_fake, payroll_pascal
        )),
        "Java internal import out of sync:\n{}",
        ctrl_src
    );

    // 3. Protected JDK & Spring/SLF4J imports MUST NOT be renamed
    for protected_imp in [
        "import java.math.BigDecimal;",
        "import java.util.List;",
        "import org.slf4j.Logger;",
        "import org.slf4j.LoggerFactory;",
        "import org.springframework.web.bind.annotation.GetMapping;",
        "import org.springframework.web.bind.annotation.RestController;",
    ] {
        assert!(
            ctrl_src.contains(protected_imp),
            "protected Java import '{}' was mutated:\n{}",
            protected_imp,
            ctrl_src
        );
    }

    // 4. MyBatis XML namespace & resultType synchronized
    let xml_shadow = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/resources/mapper/PayrollRecordMapper.xml",
    );
    let xml_src = read_text(shadow.path(), &xml_shadow);
    assert!(
        xml_src.contains(&format!(
            "namespace=\"com.{}.{}.mapper.{}RecordMapper\"",
            acme_fake, payroll_fake, payroll_pascal
        )),
        "MyBatis XML namespace out of sync:\n{}",
        xml_src
    );
    assert!(
        xml_src.contains(&format!(
            "type=\"com.{}.{}.model.{}Record\"",
            acme_fake, payroll_fake, payroll_pascal
        )),
        "MyBatis XML resultMap type out of sync:\n{}",
        xml_src
    );

    // 5. pom.xml groupId & artifactId synchronized, Spring/MyBatis/Lombok deps untouched
    let pom_src = read_text(shadow.path(), "pom.xml");
    assert!(
        pom_src.contains(&format!("<groupId>com.{}.{}</groupId>", acme_fake, payroll_fake)),
        "pom.xml groupId out of sync:\n{}",
        pom_src
    );
    assert!(
        pom_src.contains("<groupId>org.springframework.boot</groupId>")
            && pom_src.contains("<artifactId>mybatis-spring-boot-starter</artifactId>")
            && pom_src.contains("<artifactId>lombok</artifactId>"),
        "pom.xml protected third-party dependencies were mutated:\n{}",
        pom_src
    );
}
