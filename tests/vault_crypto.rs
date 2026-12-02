mod common;
use common::{run_git, shadow_path_for, write_text, CliOutput};
use cosveil::config::vault_path;
use cosveil::{Config, Vault};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
use tempfile::TempDir;

const VAR: &str = "COSVEIL_PASSPHRASE";
const ALT: &str = "COSVEIL_TEST_PASSPHRASE";
const PW: &str = "  portable test passphrase!  ";
const ORIGINAL: &str = "orchid71";

// All passphrases are synthetic and scoped to one child process. The test
// runner's environment is never consulted, printed, or changed.
fn cli(cwd: &Path, args: &[&str], vars: &[(&str, &str)]) -> CliOutput {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cosveil"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove(VAR)
        .env_remove(ALT);
    for &(k, v) in vars {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    CliOutput {
        code: out.status.code().unwrap(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

fn ok(cwd: &Path, args: &[&str], vars: &[(&str, &str)]) -> String {
    let o = cli(cwd, args, vars);
    o.assert_success("vault operation");
    o.stdout
}

fn temp() -> TempDir {
    TempDir::new_in(std::env::current_exe().unwrap().parent().unwrap()).unwrap()
}
fn json_file(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn text(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn assert_rotated(before: &Value, after: &Value) {
    assert_eq!(after["cosveil_vault_encrypted"], true);
    for field in ["salt_hex", "nonce_hex", "tag_hex", "ciphertext_hex"] {
        assert_ne!(before[field], after[field], "{} must be fresh", field);
    }
}
fn assert_private_mode(_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn exact_bytes_sources_status_and_no_mutation_on_refusal() {
    let tmp = temp();
    let base = tmp.path();
    let r = base.join("repo");
    let p = Vault::new_deterministic("fixture").save(&r).unwrap();
    let mut legacy = json_file(&p);
    legacy["future_extension"] = json!({"private_note":"OriginalCanary-2048"});
    let original = format!("  {}\r\n\r\n", legacy);
    fs::write(&p, &original).unwrap();
    let plain: Value = serde_json::from_str(&ok(
        base,
        &["vault", "status", "--repo", "repo", "--json"],
        &[],
    ))
    .unwrap();
    assert_eq!(
        plain,
        json!({"state":"plaintext","locked":false,"schema_version":1})
    );

    let passfile = base.join("private-passphrase");
    fs::write(&passfile, "\r\n").unwrap();
    for (args, vars, needle) in [
        (vec!["vault", "lock"], vec![], "COSVEIL_PASSPHRASE"),
        (
            vec!["vault", "lock", "--passphrase-env", ALT],
            vec![(VAR, PW)],
            ALT,
        ),
        (vec!["vault", "lock"], vec![(VAR, "")], "empty passphrase"),
        (
            vec!["vault", "lock", "--passphrase-file", text(&passfile)],
            vec![],
            "empty passphrase",
        ),
        (
            vec!["vault", "lock", "--passphrase-file", text(&p)],
            vec![],
            "itself",
        ),
        (vec!["vault", "unlock"], vec![], "already plaintext"),
    ] {
        let o = cli(&r, &args, &vars);
        assert_eq!(o.code, 1, "{}", o.combined());
        assert!(o.stderr.contains(needle), "{}", o.stderr);
        assert_eq!(fs::read(&p).unwrap(), original.as_bytes());
    }
    assert_eq!(
        cli(
            &r,
            &[
                "vault",
                "lock",
                "--passphrase-file",
                text(&passfile),
                "--passphrase-env",
                ALT
            ],
            &[]
        )
        .code,
        2
    );

    fs::write(&passfile, format!("{}\r\n", PW)).unwrap();
    ok(
        &r,
        &["vault", "lock", "--passphrase-file", text(&passfile)],
        &[(VAR, "unrelated")],
    );
    assert_private_mode(&p);
    let sealed = fs::read(&p).unwrap();
    let raw = std::str::from_utf8(&sealed).unwrap();
    assert!(!raw.contains("OriginalCanary") && !raw.contains("seed_hex") && !raw.contains(PW));
    let header: Value = serde_json::from_slice(&sealed).unwrap();
    let status: Value = serde_json::from_str(&ok(&r, &["vault", "status", "--json"], &[])).unwrap();
    assert_eq!(
        status,
        json!({"locked":true,"state":"locked","format_version":1,"kdf":"pbkdf2-hmac-sha256","iterations":200000,"cipher":"chacha20-poly1305"})
    );
    assert_eq!(
        (
            header["salt_hex"].as_str().unwrap().len(),
            header["nonce_hex"].as_str().unwrap().len(),
            header["tag_hex"].as_str().unwrap().len()
        ),
        (32, 24, 32)
    );
    assert_eq!(
        header["ciphertext_hex"].as_str().unwrap().len(),
        original.len() * 2
    );

    for (args, vars, needle) in [
        (vec!["vault", "lock"], vec![], "already locked"),
        (vec!["vault", "unlock"], vec![], "COSVEIL_PASSPHRASE"),
        (
            vec!["vault", "unlock", "--passphrase-env", ALT],
            vec![(VAR, PW), (ALT, "wrong")],
            "authentication failed",
        ),
    ] {
        let o = cli(&r, &args, &vars);
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains(needle), "{}", o.stderr);
        assert_eq!(fs::read(&p).unwrap(), sealed);
        assert_eq!(fs::read_dir(p.parent().unwrap()).unwrap().count(), 1);
    }
    // Header tampering belongs to authentication; unsupported algorithms and
    // attacker-controlled iteration counts must not be attempted at all.
    for (field, value, needle) in [
        (
            "salt_hex",
            json!(if header["salt_hex"] == "00".repeat(16) {
                "11".repeat(16)
            } else {
                "00".repeat(16)
            }),
            "authentication failed",
        ),
        (
            "tag_hex",
            json!(if header["tag_hex"] == "00".repeat(16) {
                "11".repeat(16)
            } else {
                "00".repeat(16)
            }),
            "authentication failed",
        ),
        ("iterations", json!(u32::MAX), "unsupported"),
        ("cipher", json!("other"), "unsupported"),
        ("cosveil_vault_encrypted", json!(false), "marker"),
    ] {
        let mut changed = header.clone();
        changed[field] = value;
        let bytes = serde_json::to_vec(&changed).unwrap();
        fs::write(&p, &bytes).unwrap();
        let o = cli(&r, &["vault", "unlock"], &[(VAR, PW)]);
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains(needle), "{}", o.stderr);
        assert_eq!(fs::read(&p).unwrap(), bytes);
    }
    fs::write(&p, &sealed).unwrap();
    ok(
        base,
        &["vault", "unlock", "--repo", "repo", "--passphrase-env", ALT],
        &[(ALT, PW)],
    );
    assert_eq!(fs::read(&p).unwrap(), original.as_bytes());
    assert_private_mode(&p);
}

#[test]
fn locked_workflow_only_rotates_on_vault_writes_and_audit_blocks_copies() {
    let tmp = temp();
    let (r, s, h) = (
        tmp.path().join("repo"),
        tmp.path().join("shadow"),
        tmp.path().join("handoff"),
    );
    fs::create_dir(&r).unwrap();
    run_git(&r, &["init", "-q"]);
    let mut cfg = Config::default();
    cfg.stem_glossary.insert("payroll".into(), "velrik".into());
    cfg.save(&r).unwrap();
    write_text(&r, "payroll.sql", "SELECT payroll_id FROM payroll_batch;\n");
    write_text(
        &r,
        "settings.properties",
        &format!("db.password={}\n", ORIGINAL),
    );
    ok(&r, &["init"], &[]);
    let p = vault_path(&r);
    let plain = fs::read_to_string(&p).unwrap();
    assert!(plain.contains("payroll") && plain.contains(ORIGINAL));
    let key = [(VAR, PW)];
    ok(&r, &["vault", "lock"], &key);
    let locked = json_file(&p);
    let encoded = locked.to_string();
    for private in ["seed_hex", "l1_tokens", "payroll", "velrik", ORIGINAL, PW] {
        assert!(!encoded.contains(private));
    }
    let export = ["export", "--out", text(&s), "--level", "l2"];
    let config = fs::read(r.join(".cosveil/config.toml")).unwrap();
    let baseline = fs::read(r.join(".cosveil/shadow-state.json")).unwrap();
    let old = fs::read(&p).unwrap();
    let wrong = cli(&r, &export, &[(VAR, "wrong")]);
    assert_eq!(wrong.code, 1);
    assert!(wrong.stderr.contains("authentication failed"));
    assert!(!s.exists());
    assert_eq!(cli(&r, &["init", "--force"], &[]).code, 1);
    assert_eq!(fs::read(&p).unwrap(), old);
    assert_eq!(fs::read(r.join(".cosveil/config.toml")).unwrap(), config);
    assert_eq!(
        fs::read(r.join(".cosveil/shadow-state.json")).unwrap(),
        baseline
    );

    ok(&r, &export, &key);
    let exported = json_file(&p);
    assert_rotated(&locked, &exported);
    let kept = fs::read(&p).unwrap();
    let audit = ["audit", text(&s), "--vault", text(&p), "--json"];
    let handoff = [
        "handoff",
        "--from",
        text(&s),
        "--out",
        text(&h),
        "--vault",
        text(&p),
        "--json",
    ];
    let restore = ["restore", "--from", text(&s), "--dry-run"];
    let unmask = ["prompt", "--unmask", "--text", "VelrikBatch"];
    for args in [
        &audit[..],
        &handoff,
        &restore,
        &unmask,
        &["status", "--json"],
        &["classify", "--export-prompt"],
    ] {
        let missing = cli(&r, args, &[]);
        assert_eq!(missing.code, 1, "{}", missing.combined());
        assert!(
            missing.stderr.contains(VAR) && missing.stderr.contains("cosveil vault unlock"),
            "{}",
            missing.stderr
        );
    }
    assert!(!h.exists());
    assert_eq!(ok(&r, &unmask, &key), "PayrollBatch");
    assert!(!ok(&r, &["classify", "--export-prompt"], &key).contains(ORIGINAL));
    assert!(ok(&r, &["status", "--json"], &key).contains("mapped_stems"));
    let clean: Value = serde_json::from_str(&ok(&r, &audit, &key)).unwrap();
    assert_eq!(clean["passed"], true);
    let published: Value = serde_json::from_str(&ok(&r, &handoff, &key)).unwrap();
    assert_eq!(published["published"], true);
    assert!(!h.join(".cosveil").exists() && !s.join(".cosveil").exists());
    assert_eq!(
        fs::read(&p).unwrap(),
        kept,
        "read-only operations must not rotate"
    );

    let masked = ok(
        &r,
        &[
            "prompt",
            "--mask",
            "--update-vault",
            "--text",
            "password=violet82",
        ],
        &key,
    );
    assert!(!masked.contains("violet82"));
    assert_rotated(&exported, &json_file(&p));
    let kept = fs::read(&p).unwrap();
    assert_eq!(
        ok(&r, &["prompt", "--unmask", "--text", &masked], &key),
        "password=violet82"
    );
    let shadow_sql = shadow_path_for(&r, &s, "payroll.sql");
    write_text(
        &s,
        &shadow_sql,
        "SELECT velrik_id FROM velrik_batch WHERE velrik_id = 2;\n",
    );
    ok(&r, &restore, &key);
    assert!(!fs::read_to_string(r.join("payroll.sql"))
        .unwrap()
        .contains("WHERE"));
    ok(&r, &["restore", "--from", text(&s), "--apply"], &key);
    assert_eq!(
        fs::read_to_string(r.join("payroll.sql")).unwrap(),
        "SELECT payroll_id FROM payroll_batch WHERE payroll_id = 2;\n"
    );
    assert_eq!(fs::read(&p).unwrap(), kept);

    for name in ["vault.json", "renamed.json"] {
        fs::copy(&p, s.join(name)).unwrap();
    }
    let leak = cli(&r, &["audit", text(&s), "--json"], &[]);
    assert_eq!(leak.code, 2, "{}", leak.combined());
    let report: Value = serde_json::from_str(&leak.stdout).unwrap();
    for name in ["vault.json", "renamed.json"] {
        assert!(report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["file"] == name
                && f["severity"] == "critical"
                && f["category"] == "vault_leak"));
    }
    ok(&r, &["vault", "unlock"], &key);
    let v = Vault::load(&r).unwrap();
    assert_eq!(v.stems.get_forward("payroll"), Some("velrik"));
    assert!(v.l1_tokens.contains_original(ORIGINAL) && v.l1_tokens.contains_original("violet82"));
}

#[test]
fn lock_refuses_a_linked_root_hardlinked_plaintext_and_busy_writer() {
    let tmp = temp();
    let r = tmp.path().join("repo");
    let p = Vault::new_deterministic("private").save(&r).unwrap();
    let raw = fs::read(&p).unwrap();
    let alias = tmp.path().join("alias");
    #[cfg(windows)]
    assert!(Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&alias)
        .arg(&r)
        .output()
        .unwrap()
        .status
        .success());
    #[cfg(unix)]
    std::os::unix::fs::symlink(&r, &alias).unwrap();
    let key = [(VAR, PW)];
    let linked = cli(tmp.path(), &["vault", "lock", "--repo", "alias"], &key);
    assert_eq!(linked.code, 1);
    assert!(linked.stderr.contains("symlink") || linked.stderr.contains("reparse"));
    let copy = tmp.path().join("other-name");
    fs::hard_link(&p, &copy).unwrap();
    let hard = cli(&r, &["vault", "lock"], &key);
    assert_eq!(hard.code, 1);
    assert!(hard.stderr.contains("multiply linked"));
    assert_eq!(fs::read(&copy).unwrap(), raw);
    fs::remove_file(copy).unwrap();
    let guard = p.with_file_name("vault.json.write-lock");
    fs::create_dir(&guard).unwrap();
    let busy = cli(&r, &["vault", "lock"], &key);
    assert_eq!(busy.code, 1);
    assert!(busy.stderr.contains("writer busy"));
    assert!(guard.is_dir(), "never remove someone else's guard");
    assert_eq!(fs::read(&p).unwrap(), raw);
}

#[test]
fn decrypts_portable_v1_envelope_from_an_independent_implementation() {
    // Node/OpenSSL: pbkdf2Sync("interop test only", salt, 200000, 32, "sha256");
    // createCipheriv("chacha20-poly1305", key, nonce), setAAD(ASCII v1 header).
    // No Node, OpenSSL, or non-Rust dependency is required to run this test.
    let tmp = temp();
    let r = tmp.path();
    let p = vault_path(r);
    fs::create_dir(p.parent().unwrap()).unwrap();
    let header = json!({
        "cosveil_vault_encrypted":true, "format_version":1, "kdf":"pbkdf2-hmac-sha256",
        "iterations":200000, "salt_hex":"000102030405060708090a0b0c0d0e0f",
        "cipher":"chacha20-poly1305", "nonce_hex":"f0f1f2f3f4f5f6f7f8f9fafb",
        "tag_hex":"c744a20e434bb65a7fb8bd7ce4139831",
        "ciphertext_hex":concat!(
            "614824ccfb895068fc1d9175173d5763f3adc68fc2ff851ffa486a8f46d7859d",
            "5670cf9ed15f48fb4241463f41ba6cbe9c3c2ca1e689383e0885fd6e403ef659",
            "a251d6e9f463cd9373b819b987887a83f76cd428eec4dfba3480809696a77cad",
            "55f072f17f648c531fc09242ebd159fdd0b34cf34c8d4e8f5acabc9fc8339891",
            "1728174c6f29f77965fcf92294670978cef9cf1b1db4bc6294146b19a00dfbef",
            "ce0f1cd601a64df364535e7a283bb6f184d4de80a4c3f8999fe354ec113b7f55",
            "ba520555940f9817416fecfa010bbd493dd34385fe24a17dbcd5220c8a9e2aef",
            "7fa84d716b57ace47a0d09accbba8f1884909cd6aea275b33bdfbe18492364f4b",
            "f0dba014be2768781df10781ba3493287a4fc5c37a38d69f38a2b72516b1cd21",
            "d2c3814")
    });
    fs::write(&p, serde_json::to_vec(&header).unwrap()).unwrap();
    ok(r, &["vault", "unlock"], &[(VAR, "interop test only")]);
    let plain = fs::read_to_string(&p).unwrap();
    assert!(plain.ends_with("\r\n"));
    assert_eq!(
        Vault::from_json_str(&plain).unwrap().seed_hex,
        "f1".repeat(32)
    );
}

#[cfg(windows)]
#[test]
fn failed_state_publication_restores_the_exact_encrypted_envelope() {
    use std::os::windows::fs::OpenOptionsExt;
    let tmp = temp();
    let (r, s) = (tmp.path().join("repo"), tmp.path().join("shadow"));
    fs::create_dir(&r).unwrap();
    run_git(&r, &["init", "-q"]);
    write_text(&r, "record.txt", "version one\n");
    ok(&r, &["init"], &[]);
    let key = [(VAR, PW)];
    ok(&r, &["vault", "lock"], &key);
    let export = ["export", "--out", text(&s), "--force"];
    ok(&r, &export, &key);
    let p = vault_path(&r);
    let before = fs::read(&p).unwrap();
    let state = r.join(".cosveil/shadow-state.json");
    let old_state = fs::read(&state).unwrap();
    write_text(&s, "record.txt", "valuable pending edit\n");
    write_text(&r, "settings.properties", "db.password=freshSecretValue!\n");
    let hold = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&state)
        .unwrap();
    let refused = cli(&r, &export, &key);
    drop(hold);
    assert_eq!(refused.code, 1);
    assert!(
        refused.stderr.contains("shadow-state.json"),
        "{}",
        refused.stderr
    );
    assert_eq!(fs::read(&p).unwrap(), before);
    assert_eq!(json_file(&p)["cosveil_vault_encrypted"], true);
    assert_eq!(fs::read(&state).unwrap(), old_state);
    assert_eq!(
        fs::read_to_string(s.join("record.txt")).unwrap(),
        "valuable pending edit\n"
    );
    assert!(!p.with_file_name("vault.json.write-lock").exists());
}

#[test]
fn a_stale_snapshot_cannot_overwrite_a_later_successful_mapping_update() {
    use cosveil::L1Category;
    let tmp = temp();
    let r = tmp.path();
    let path = Vault::new_deterministic("synthetic-concurrency")
        .save(r)
        .unwrap();
    let mut a = Vault::load(r).unwrap();
    let mut b = a.clone();
    let first = a
        .get_or_create_l1(L1Category::Password, "first-private-word")
        .unwrap();
    a.save(r).unwrap();
    // Reusing the same writer after a successful guarded save is supported.
    a.get_or_create_l1(L1Category::Password, "second-private-word")
        .unwrap();
    a.save(r).unwrap();
    let committed = fs::read(&path).unwrap();
    b.get_or_create_l1(L1Category::Password, "stale-private-word")
        .unwrap();
    let guard = path.with_file_name("vault.json.write-lock");
    fs::create_dir(&guard).unwrap();
    assert!(b.save(r).unwrap_err().to_string().contains("writer busy"));
    fs::remove_dir(&guard).unwrap();
    assert!(b.save(r).unwrap_err().to_string().contains("vault changed"));
    assert_eq!(fs::read(&path).unwrap(), committed);
    assert_eq!(
        Vault::load(r).unwrap().l1_tokens.get_reverse(&first),
        Some("first-private-word")
    );
    // Raw (not semantic) comparison: a lock operation can change only the
    // envelope while leaving every mapping identical.
    let old = Vault::load(r).unwrap();
    ok(r, &["vault", "lock"], &[(VAR, PW)]);
    let sealed = fs::read(&path).unwrap();
    assert!(old
        .save(r)
        .unwrap_err()
        .to_string()
        .contains("vault changed"));
    assert_eq!(fs::read(path).unwrap(), sealed);
}

#[test]
fn audit_blocks_renamed_text_vaults_and_refuses_an_explicit_linked_vault() {
    let tmp = temp();
    let base = tmp.path();
    let repo = base.join("repo");
    let artifact = base.join("artifact");
    fs::create_dir(&artifact).unwrap();
    let p = Vault::new_deterministic("synthetic-fingerprint")
        .save(&repo)
        .unwrap();
    fs::copy(&p, artifact.join("plain.bak")).unwrap();
    ok(&repo, &["vault", "lock"], &[(VAR, PW)]);
    fs::copy(&p, artifact.join("locked.txt")).unwrap();
    fs::copy(&p, artifact.join("permitted.png")).unwrap();
    let out = cli(
        base,
        &["audit", "artifact", "--allow-opaque-ext", "png", "--json"],
        &[],
    );
    assert_eq!(out.code, 2);
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    for name in ["plain.bak", "locked.txt", "permitted.png"] {
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["file"] == name
                    && f["severity"] == "critical"
                    && f["category"] == "vault_leak"),
            "{}",
            name
        );
    }
    let alias = base.join("linked");
    #[cfg(windows)]
    assert!(Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&alias)
        .arg(&repo)
        .output()
        .unwrap()
        .status
        .success());
    #[cfg(unix)]
    std::os::unix::fs::symlink(&repo, &alias).unwrap();
    let explicit = alias.join(".cosveil/vault.json");
    let before = fs::read(&p).unwrap();
    let audit = cli(
        base,
        &["audit", "artifact", "--vault", text(&explicit), "--json"],
        &[(VAR, PW)],
    );
    assert_eq!(audit.code, 1);
    assert!(
        audit.stdout.is_empty()
            && (audit.stderr.contains("symlink") || audit.stderr.contains("reparse"))
    );
    let prompt = cli(
        &repo,
        &["prompt", "--mask", "--file", text(&explicit)],
        &[(VAR, PW)],
    );
    assert_eq!(prompt.code, 1);
    assert!(prompt.stdout.is_empty());
    assert_eq!(fs::read(p).unwrap(), before);
}
