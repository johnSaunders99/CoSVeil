//! Fixed-seed properties for the real analyzers, mapper and CLI. The companion
//! tests/support/stress_aead.rs runs against private seal/open in the lib test
//! harness; no test-only crypto interface is shipped in a release.
mod common;
#[path = "support/stress_rng.rs"]
mod prng;

use common::{
    read_text, run_cosveil, run_git, shadow_path_for, snapshot_tree, write_bytes, write_text,
};
use cosveil::audit::{run_audit, AuditOptions};
use cosveil::l1::{detect_l1_matches, mask_l1, unmask_l1};
use cosveil::lang::analyze_file;
use cosveil::mapper::{anonymize_content, reverse_map_content};
use cosveil::stemmer::{forward_map_identifier, reverse_map_identifier};
use cosveil::types::{
    decode_text_with_encoding, encode_text_with_encoding, LanguageKind, TextEncoding,
};
use cosveil::{AnonymizationLevel as Level, Config, EffectiveCommentPolicy as Comments, Vault};
use prng::Rng;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const WORDS: &[(&str, &str)] = &[
    ("payroll", "payrolls"),
    ("subsidiary", "subsidiaries"),
    ("bonus", "bonuses"),
    ("batch", "batches"),
    ("tax", "taxes"),
    ("address", "addresses"),
    ("entry", "entries"),
    ("voucher", "vouchers"),
];

fn vocabulary() -> Vault {
    let mut vault = Vault::new_deterministic("synthetic-v1.3-property");
    let pool = cosveil::lang::wordlists::synthetic_fake_stem_pool();
    for &(word, plural) in WORDS {
        vault
            .get_or_create_stem(word, Some(plural), pool, &BTreeSet::new())
            .unwrap();
    }
    vault
}

#[test]
fn seeded_fragments_survive_decoding_analysis_mapping_and_audit() {
    let tmp = TempDir::new().unwrap();
    let cfg = Config::default();
    let mut rng = Rng::new(1);
    let atoms = [
        "payroll",
        "中文",
        "𠀀",
        "e\u{301}",
        "🛶",
        "\\",
        "\\\"",
        "\\界",
        "'",
        "\u{2028}",
        "\t",
        "\r\n",
        "/*",
        "*/",
        "//",
        "--",
        "#{",
        ":",
        "=",
        "'unclosed",
        "\\uD800",
        "\"\"\"",
        "[]",
        "${",
        "service/",
        "10.11.12.13",
    ];
    let configs = ["sql", "xml", "yaml", "json", "properties", "toml"];
    let mut vault = vocabulary();
    for case in 0..300 {
        let mut fragment = String::new();
        for _ in 0..(4 + rng.index(18)) {
            fragment.push_str(atoms[rng.index(atoms.len())]);
        }
        // A uniformly sampled supplementary-plane scalar, not just fixed CJK literals.
        fragment.push(char::from_u32(0x10000 + rng.index(0x100000) as u32).unwrap());
        let end = if case % 2 == 0 { "\"" } else { "\\" };
        let ext = configs[case % configs.len()];
        let data = match ext {
            "sql" => format!("SELECT payroll_id FROM payroll WHERE name='{}", fragment),
            "xml" => format!(
                "<mapper namespace=\"payroll\"><select id=\"{}{}",
                fragment, end
            ),
            "json" => format!("{{\"password\":\"{}{}", fragment, end),
            _ => format!("payroll.password: \"{}{}", fragment, end),
        };
        let sources = [
            (
                "java",
                format!("class Payroll {{ String note = \"{}{}; }}", fragment, end),
            ),
            (
                "go",
                format!("package payroll\nvar note = \"{}{}\n", fragment, end),
            ),
            (ext, data),
        ];
        for (n, (suffix, raw)) in sources.iter().enumerate() {
            let name = format!("sample{:03}.{}", case, suffix);
            let path = Path::new(&name);
            let encoding = match (case + n) % 4 {
                0 => TextEncoding::Utf8,
                1 => TextEncoding::Utf8Bom,
                2 => TextEncoding::Utf16LeBom,
                _ => TextEncoding::Utf16BeBom,
            };
            let bytes = encode_text_with_encoding(raw, encoding);
            let (text, observed) = decode_text_with_encoding(&bytes).unwrap();
            assert_eq!((&text, observed), (raw, encoding), "case {}", case);
            let a = analyze_file(&text, path, &cfg);
            for span in a
                .tokens
                .iter()
                .map(|t| t.span)
                .chain(a.comments.iter().map(|t| t.span))
                .chain(a.strings.iter().map(|t| t.span))
            {
                assert!(
                    text.get(span.start..span.end).is_some(),
                    "{} {:?}",
                    name,
                    span
                );
            }
            for m in detect_l1_matches(&text, &cfg) {
                assert_eq!(
                    text.get(m.span.start..m.span.end),
                    Some(m.raw.as_str()),
                    "{}",
                    name
                );
            }
            let masked = mask_l1(&text, &mut vault, &cfg).unwrap();
            assert_eq!(unmask_l1(&masked, &vault), text, "L1 bytes: {}", name);
            let kind = LanguageKind::from_path(path);
            let mapped = anonymize_content(
                &text,
                path,
                kind,
                Level::L3,
                Comments::Strip,
                &mut vault,
                &cfg,
            )
            .unwrap();
            let _restorable = reverse_map_content(&mapped, path, kind, Level::L3, &vault, &cfg);
            // Rotate which raw input goes on disk; audit sees all language/encoding pairings.
            if n == (case / configs.len() + case) % 3 {
                write_bytes(tmp.path(), &name, &bytes);
            }
        }
    }
    // Ill-formed UTF-16 must not be silently interpreted as inspected text.
    for i in 0..32 {
        let mut invalid = if i % 2 == 0 {
            vec![0xff, 0xfe, 0x00, 0xd8]
        } else {
            vec![0xfe, 0xff, 0xd8, 0x00]
        };
        invalid.extend(rng.bytes(1)); // Unpaired surrogate plus an odd byte.
        assert!(decode_text_with_encoding(&invalid).is_none());
        write_bytes(tmp.path(), &format!("invalid{}.properties", i), &invalid);
    }
    let report = run_audit(&AuditOptions {
        shadow_dir: tmp.path().to_owned(),
        vault_path: None,
        config_path: None,
        json_output: false,
    })
    .unwrap();
    assert_eq!(report.files_scanned, 300);
    assert_eq!(report.opaque_files().len(), 32);
    assert_eq!(report.exit_code(), 2);
}

fn title(s: &str) -> String {
    format!("{}{}", s[..1].to_ascii_uppercase(), &s[1..])
}

#[test]
fn seeded_compounds_are_changed_injective_and_exactly_reversible() {
    let mut rng = Rng::new(2);
    let vault = vocabulary();
    let mut inverse = BTreeMap::new();
    for case in 0..1024 {
        let mut words = Vec::new();
        for _ in 0..(2 + rng.index(4)) {
            let (one, many) = WORDS[rng.index(WORDS.len())];
            words.push(if rng.index(2) == 0 { one } else { many });
        }
        // Exercise each shape for the *same* randomized multi-stem input.
        let pascal = words.iter().map(|s| title(s)).collect::<String>();
        for name in [
            pascal.clone(),
            format!("{}{}", words[0], &pascal[words[0].len()..]),
            format!("HTTP{}URL", pascal),
            format!("get{}ID", pascal),
            words.join("_"),
            words.join("_").to_ascii_uppercase(),
            words.join("-"),
        ] {
            let shadow = forward_map_identifier(&name, &vault, true);
            assert_ne!(name, shadow, "no stem mapped: case {}", case);
            assert_eq!(
                shadow.as_bytes()[0].is_ascii_uppercase(),
                name.as_bytes()[0].is_ascii_uppercase()
            );
            assert_eq!(
                reverse_map_identifier(&shadow, &vault, true),
                name,
                "case {}",
                case
            );
            if let Some(previous) = inverse.insert(shadow, name.clone()) {
                assert_eq!(previous, name, "two distinct inputs produced one alias");
            }
        }
    }
    assert!(inverse.len() > 4000);
    common::assert_vault_strictly_bijective(&vault);
}

#[test]
fn seeded_vaults_round_trip_and_reject_a_single_changed_bit_on_disk() {
    // The production RNG must still pick its own salts and nonces. The payloads,
    // tamper fields and bit positions under test are deterministic.
    let tmp = TempDir::new().unwrap();
    let mut r = Rng::new(4);
    let vars = [("COSVEIL_PASSPHRASE", "synthetic property test only")];
    for (i, field) in ["ciphertext_hex", "nonce_hex", "tag_hex"]
        .iter()
        .enumerate()
    {
        let repo = tmp.path().join(format!("fixture{}", i));
        let mut vault = Vault::new_deterministic(&format!("fixture-{}", i));
        for _ in 0..(1 + 4 * i) {
            let value = format!("synthetic-{}", hex::encode(r.bytes(17)));
            vault
                .get_or_create_l1(cosveil::L1Category::Password, &value)
                .unwrap();
        }
        let path = vault.save(&repo).unwrap();
        let original = fs::read(&path).unwrap();
        let cli = |cmd| common::run_cosveil_with_env(&["vault", cmd], Some(&repo), &vars);
        cli("lock").assert_success("encrypt seeded vault");
        let sealed = fs::read(&path).unwrap();
        let mut envelope: Value = serde_json::from_slice(&sealed).unwrap();
        assert_eq!(envelope["cipher"], "chacha20-poly1305");
        let mut bytes = hex::decode(envelope[*field].as_str().unwrap()).unwrap();
        let pos = r.index(bytes.len());
        bytes[pos] ^= 1 << r.index(8);
        envelope[*field] = hex::encode(bytes).into();
        let damaged = serde_json::to_vec(&envelope).unwrap();
        fs::write(&path, &damaged).unwrap();
        let refused = cli("unlock");
        assert_eq!(refused.code, 1, "modified {} must fail", field);
        assert!(refused.stderr.contains("authentication failed"));
        assert_eq!(
            fs::read(&path).unwrap(),
            damaged,
            "no write on authentication failure"
        );
        fs::write(&path, sealed).unwrap();
        cli("unlock").assert_success("decrypt intact seeded vault");
        assert_eq!(fs::read(path).unwrap(), original);
    }
}

fn bench_repo(root: &Path) {
    write_text(root, ".gitignore", ".cosveil/\n");
    write_text(root, "go.mod", "module example.test/harbor\n\ngo 1.17\n");
    // 33 independent booking desks: model, service, wire contract, handler, SQL, config.
    for i in 0..33 {
        let java = format!("java/harbor/desk{:02}", i);
        let go = format!("go/desk{:02}", i);
        write_text(root, &format!("{}/Mooring{:02}.java", java, i), &format!(
            "package harbor.desk{0:02};\npublic class Mooring{0:02} {{\n    public int reserved;\n}}\n", i));
        write_text(root, &format!("{}/Dispatch{:02}.java", java, i), &format!(
            "package harbor.desk{0:02};\npublic class Dispatch{0:02} {{\n    // 合成夜班容量\n    public int free(Mooring{0:02} row) {{\n        return {1} - row.reserved;\n    }}\n}}\n", i, 24+i));
        write_text(root, &format!("{}/model.go", go),
            "package desk\n\ntype Mooring struct { Reserved int `json:\"reserved\" db:\"reserved_units\"` }\n");
        write_text(root, &format!("{}/service.go", go), &format!(
            "package desk\n\n// 合成可用数\nfunc Free(row Mooring) int {{\n\treturn {} - row.Reserved\n}}\n", 24+i));
        write_text(
            root,
            &format!("db/desk{:02}.sql", i),
            &format!(
                "SELECT SUM(reserved_units) FROM mooring_slot WHERE desk_id = {};\n",
                i
            ),
        );
        write_text(
            root,
            &format!("config/desk{:02}.yaml", i),
            &format!(
                "desk_id: {}\ncapacity: {}\npassword: synthetic-only-{:02}\n",
                i,
                24 + i,
                i
            ),
        );
    }
}

#[test]
fn bench_200_files() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    bench_repo(&repo);
    run_git(&repo, &["init", "-q", "--template="]);
    let original = snapshot_tree(&repo, true, true);
    assert_eq!(original.len(), 200);
    let bytes: usize = original.values().map(Vec::len).sum();
    // Keep aliases reproducible even though the temporary path and Git timestamps vary.
    Vault::new_deterministic("synthetic-200-desk-v1")
        .save(&repo)
        .unwrap();
    let mut cfg = Config::default();
    cfg.stem_glossary
        .insert("mooring".to_string(), "velrik".to_string());
    cfg.save(&repo).unwrap();
    let mut timings = Vec::new();
    let mut cli = |phase: &'static str, args: &[&str]| {
        let t = Instant::now();
        let out = run_cosveil(args, Some(&repo));
        let elapsed = t.elapsed();
        out.assert_success(phase);
        timings.push((phase, elapsed));
        out.stdout
    };
    let val = |s: String| serde_json::from_str::<Value>(&s).unwrap();
    let init = val(cli("init", &["init", "--json"]));
    assert_eq!(init["files_scanned"], 200);
    assert!(init["l1_tokens_discovered"].as_u64().unwrap() >= 33);
    for (level, dest) in [("l2", "../l2"), ("l3", "../l3")] {
        let export = val(cli(
            if level == "l2" {
                "export L2"
            } else {
                "export L3"
            },
            &["export", "--level", level, "--out", dest, "--json"],
        ));
        assert_eq!(export["files_exported"], 200);
        assert_eq!(export["binary_files_copied"], 0);
        let root = tmp.path().join(level);
        let service = shadow_path_for(&repo, &root, "java/harbor/desk00/Dispatch00.java");
        let model = shadow_path_for(&repo, &root, "java/harbor/desk00/Mooring00.java");
        let class = |s: &str| {
            Path::new(s)
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        };
        let mapped = read_text(&root, &service);
        assert!(
            !mapped.contains("Mooring00") && !mapped.contains("合成"),
            "{}: {}",
            level,
            mapped
        );
        assert!(mapped.contains(&format!("class {}", class(&service))));
        assert!(
            mapped.contains(&class(&model))
                && read_text(&root, &model).contains(&format!("class {}", class(&model)))
        );
        assert_eq!(
            class(&service).starts_with("CvType"),
            level == "l3",
            "{}: {}",
            level,
            mapped
        );
        let yaml = read_text(&root, &shadow_path_for(&repo, &root, "config/desk00.yaml"));
        assert!(!yaml.contains("synthetic-only-00"));
    }
    let audit = val(cli(
        "audit L3 + HTML",
        &[
            "audit",
            "../l3",
            "--vault",
            ".cosveil/vault.json",
            "--config",
            ".cosveil/config.toml",
            "--json",
            "--html",
            "../report.html",
        ],
    ));
    assert_eq!(audit["passed"], true);
    assert_eq!(audit["files_scanned"], 200);
    let html = fs::read_to_string(tmp.path().join("report.html")).unwrap();
    assert!(html.contains("No findings were recorded") && html.contains(cosveil::VERSION));
    let report = val(cli(
        "handoff L3",
        &["handoff", "--from", "../l3", "--out", "../clean", "--json"],
    ));
    assert_eq!(report["published"], true);
    assert_eq!(report["files_scanned"], 200);
    let (shadow, handoff) = (tmp.path().join("l3"), tmp.path().join("clean"));
    assert!(!handoff.join(".git").exists() && !handoff.join(".cosveil").exists());
    assert_eq!(
        snapshot_tree(&shadow, true, false),
        snapshot_tree(&handoff, false, false)
    );
    let mut expected = original.clone();
    for path in ["java/harbor/desk00/Dispatch00.java", "go/desk00/service.go"] {
        let alias = shadow_path_for(&repo, &shadow, path);
        let before = read_text(&handoff, &alias);
        assert_eq!(before.matches("return 24 - ").count(), 1);
        write_text(
            &handoff,
            &alias,
            &before.replace("return 24 - ", "return 36 - "),
        );
        fs::copy(handoff.join(&alias), shadow.join(&alias)).unwrap();
        let src = std::str::from_utf8(&original[path]).unwrap();
        expected.insert(
            path.to_string(),
            src.replace("return 24 - ", "return 36 - ").into_bytes(),
        );
    }
    let preview = cli(
        "restore preview",
        &["restore", "--from", "../l3", "--dry-run"],
    );
    assert!(preview.contains("Dispatch00.java") && preview.contains("service.go"));
    assert_eq!(snapshot_tree(&repo, true, true), original);
    cli("restore apply", &["restore", "--from", "../l3", "--apply"]);
    assert_eq!(
        snapshot_tree(&repo, true, true),
        expected,
        "only two approved original lines may change"
    );

    let total: Duration = timings.iter().map(|(_, t)| *t).sum();
    for (name, t) in timings {
        println!("200-file bench | {:<16} | {:>7} ms", name, t.as_millis());
    }
    println!(
        "200-file bench | CLI total        | {:>7} ms | {} input bytes",
        total.as_millis(),
        bytes
    );
    // Regression guard, not a throughput SLA. Includes process startup and local Git I/O.
    assert!(
        total < Duration::from_secs(180),
        "200-file CLI workflow took {:?}",
        total
    );
}
