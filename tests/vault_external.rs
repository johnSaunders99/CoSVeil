mod common;
use common::{run_git, shadow_path_for, write_text, CliOutput};
use cosveil::{Config, Vault};
use once_cell::sync::Lazy;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

const SEAL: &str = "COSVEIL_VAULT_SEAL_CMD";
const OPEN: &str = "COSVEIL_VAULT_OPEN_CMD";
const PASSWORD: &str = "COSVEIL_PASSPHRASE";
const LABEL: &str = "Finance_HSM.v2-01";
static PYTHON: Lazy<String> = Lazy::new(|| {
    for name in (if cfg!(windows) {
        ["python", "python3"]
    } else {
        ["python3", "python"]
    })
    .iter()
    {
        if let Ok(out) = Command::new(name)
            .args(["-I", "-c", "import sys; print(sys.executable)"])
            .output()
        {
            if out.status.success() {
                return String::from_utf8(out.stdout).unwrap().trim().into();
            }
        }
    }
    panic!("the offline provider fixture needs Python 3");
});

fn text(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn file(p: &Path) -> Vec<u8> {
    fs::read(p).unwrap()
}
fn value(raw: &[u8]) -> Value {
    serde_json::from_slice(raw).unwrap()
}
fn cli(repo: &Path, args: &[&str], vars: &[(&str, &str)]) -> CliOutput {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cosveil"));
    cmd.current_dir(repo)
        .args(args)
        .env_remove(PASSWORD)
        .env_remove(OPEN)
        .env_remove(SEAL);
    for &(name, value) in vars {
        cmd.env(name, value);
    }
    let out = cmd.output().unwrap();
    CliOutput {
        code: out.status.code().unwrap(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}
fn ok(repo: &Path, args: &[&str], vars: &[(&str, &str)]) -> String {
    let out = cli(repo, args, vars);
    out.assert_success("external vault");
    out.stdout
}

struct Fixture {
    dir: TempDir,
    repo: PathBuf,
    vault: PathBuf,
    script: PathBuf,
    log: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new_in(std::env::current_exe().unwrap().parent().unwrap()).unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let vault = Vault::new_deterministic("external-fixture")
            .save(&repo)
            .unwrap();
        // Provider paths/arguments with spaces must arrive as one argument.
        let script = dir.path().join("pipe fixture.py");
        fs::write(&script, include_bytes!("support/vault_provider.py")).unwrap();
        let log = dir.path().join("local provider calls.txt");
        Self {
            dir,
            repo,
            vault,
            script,
            log,
        }
    }
    fn args(&self, mode: &str) -> Vec<String> {
        vec![
            PYTHON.to_string(),
            "-I".into(),
            self.script.to_str().unwrap().into(),
            mode.into(),
            self.log.to_str().unwrap().into(),
        ]
    }
    fn var(&self, mode: &str) -> String {
        serde_json::to_string(&self.args(mode)).unwrap()
    }
    fn explicit(&self, lock: bool, label: Option<&str>) {
        let (action, exe, arg) = if lock {
            ("lock", "--seal-cmd", "--seal-arg")
        } else {
            ("unlock", "--open-cmd", "--open-arg")
        };
        let argv = self.args(if lock { "seal" } else { "open" });
        let mut flags = vec!["vault", action, exe, &argv[0]];
        for a in argv.iter().skip(1) {
            flags.extend([arg, a]);
        }
        if let Some(label) = label {
            flags.extend(["--provider-label", label]);
        }
        // A valid CLI override does not inspect a broken environment fallback.
        ok(&self.repo, &flags, &[(SEAL, "[broken"), (OPEN, "[broken")]);
    }
    fn calls(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }
    fn envelope(&self, label: Option<&str>) -> Value {
        let header = value(&file(&self.vault));
        assert_eq!(header["cosveil_vault_encrypted"], true);
        assert_eq!(header["format_version"], 2);
        assert_eq!(header["provider"], "external");
        assert_eq!(header.get("provider_label").and_then(Value::as_str), label);
        assert_eq!(
            header.as_object().unwrap().len(),
            if label.is_some() { 5 } else { 4 }
        );
        assert!(!hex::decode(header["payload_hex"].as_str().unwrap())
            .unwrap()
            .is_empty());
        header
    }
}

#[test]
fn provider_identity_uses_only_absolute_paths_or_trusted_path_entries() {
    let f = Fixture::new();
    let original = file(&f.vault);
    let exe = Path::new(PYTHON.as_str());
    let canonical = exe.canonicalize().unwrap();
    let expected_dir = text(canonical.parent().unwrap());
    let sub = f.repo.join("sub");
    fs::create_dir(&sub).unwrap();
    // Even existing files can't give "./..." or "sub/..." executable authority.
    fs::write(f.repo.join("provider.exe"), b"inert").unwrap();
    fs::write(sub.join("provider.exe"), b"inert").unwrap();
    for candidate in ["./provider.exe", "sub/provider.exe"] {
        let mut argv = f.args("seal");
        argv[0] = candidate.into();
        let out = cli(
            &f.repo,
            &["vault", "lock", "--external"],
            &[(SEAL, &serde_json::to_string(&argv).unwrap())],
        );
        assert_eq!(out.code, 1);
        assert!(
            out.stderr
                .contains("absolute path or a bare executable name"),
            "{}",
            out.stderr
        );
        assert_eq!(file(&f.vault), original);
    }
    assert!(f.calls().is_empty());

    // A relative PATH entry contains a decoy; the absolute entry must win.
    let name = exe.file_name().unwrap();
    let decoy = sub.join(name);
    fs::write(&decoy, b"inert").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = std::env::join_paths([Path::new("sub"), exe.parent().unwrap()]).unwrap();
    let mut argv = f.args("seal");
    #[cfg(windows)]
    {
        argv[0] = exe.file_stem().unwrap().to_str().unwrap().into();
    }
    #[cfg(not(windows))]
    {
        argv[0] = name.to_str().unwrap().into();
    }
    ok(
        &f.repo,
        &["vault", "lock", "--external"],
        &[
            ("PATH", path.to_str().unwrap()),
            (SEAL, &serde_json::to_string(&argv).unwrap()),
            (OPEN, "unused"),
            (PASSWORD, "unused"),
            ("COSVEIL_FIXTURE_PROVIDER_DIR", expected_dir),
        ],
    );
    let mut opener = f.args("open");
    #[cfg(unix)]
    {
        // A trusted, explicitly named symlink is resolved once. The child
        // gets the target's directory, not the alias's directory.
        let link = f.dir.path().join("python-provider");
        std::os::unix::fs::symlink(exe, &link).unwrap();
        opener[0] = text(&link).into();
    }
    #[cfg(not(unix))]
    {
        opener[0] = text(&canonical).into();
    }
    ok(
        &f.repo,
        &["vault", "unlock"],
        &[
            (OPEN, &serde_json::to_string(&opener).unwrap()),
            ("COSVEIL_FIXTURE_PROVIDER_DIR", expected_dir),
        ],
    );
    assert_eq!(file(&f.vault), original);
    assert_eq!(f.calls().lines().collect::<Vec<_>>(), ["seal", "open"]);
}

#[cfg(windows)]
#[test]
fn windows_refuses_com_and_scripts_even_with_an_exe_sibling() {
    let f = Fixture::new();
    let original = file(&f.vault);
    for name in [
        "provider.com",
        "provider.CMD",
        "provider.bat",
        "provider.ps1",
        "no-extension",
    ] {
        let path = f.dir.path().join(name);
        fs::write(&path, b"inert").unwrap();
        fs::write(f.dir.path().join(format!("{}.exe", name)), b"inert").unwrap();
        let out = cli(&f.repo, &["vault", "lock", "--seal-cmd", text(&path)], &[]);
        assert_eq!(out.code, 1);
        assert!(
            out.stderr.contains("must be a native .exe"),
            "{}",
            out.stderr
        );
        assert_eq!(file(&f.vault), original);
    }
}

#[cfg(unix)]
#[test]
fn unix_malformed_native_image_is_a_spawn_error_not_a_child_exit() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let original = file(&f.vault);
    let invalid = f.dir.path().join("incomplete-native-image");
    fs::write(&invalid, b"\x7fELF").unwrap();
    fs::set_permissions(&invalid, fs::Permissions::from_mode(0o755)).unwrap();
    let out = cli(
        &f.repo,
        &["vault", "lock", "--seal-cmd", text(&invalid)],
        &[],
    );
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("could not start external vault provider"),
        "{}",
        out.stderr
    );
    assert_eq!(file(&f.vault), original);
}

#[test]
fn large_duplex_pipes_exact_bytes_and_status_never_invokes_a_provider() {
    let f = Fixture::new();
    let mut v = value(&file(&f.vault));
    v["future_extension"] = json!("X".repeat(384 * 1024));
    let original = format!("  {}\r\n\n", v);
    fs::write(&f.vault, &original).unwrap();
    f.explicit(true, None);
    let header = f.envelope(None);
    assert!(header["payload_hex"].as_str().unwrap().len() > 2 * 128 * 1024);
    let before = f.calls();
    let trap = f.var("fail");
    let env = [(OPEN, trap.as_str()), (SEAL, trap.as_str())];
    let status = ok(&f.repo, &["vault", "status", "--json"], &env);
    assert_eq!(
        value(status.as_bytes()),
        json!({"state":"locked","locked":true,"format_version":2,"provider":"external"})
    );
    assert!(ok(&f.repo, &["vault", "status"], &env).contains("external provider"));
    assert_eq!(f.calls(), before);
    f.explicit(false, None);
    assert_eq!(file(&f.vault), original.as_bytes());
}

#[test]
fn external_vault_lifecycle_preserves_label_only_writes_require_seal() {
    let f = Fixture::new();
    let r = &f.repo;
    let s = f.dir.path().join("shadow");
    let h = f.dir.path().join("clean");
    run_git(r, &["init", "-q"]);
    let mut cfg = Config::default();
    cfg.stem_glossary.insert("payroll".into(), "velrik".into());
    cfg.save(r).unwrap();
    write_text(r, "payroll.sql", "SELECT payroll_id FROM payroll_batch;\n");
    ok(r, &["init"], &[]);
    let (seal, open) = (f.var("seal"), f.var("open"));
    let read = [(OPEN, open.as_str())];
    let write = [(OPEN, open.as_str()), (SEAL, seal.as_str())];
    ok(
        r,
        &["vault", "lock", "--external", "--provider-label", LABEL],
        &[(SEAL, &seal)],
    );
    let before = file(&f.vault);
    f.envelope(Some(LABEL));
    assert_eq!(
        value(ok(r, &["vault", "status", "--json"], &[]).as_bytes()),
        json!({"state":"locked","locked":true,"format_version":2,"provider":"external","provider_label":LABEL})
    );
    let export = ["export", "--out", text(&s), "--level", "l2"];
    let mask = [
        "prompt",
        "--mask",
        "--update-vault",
        "--text",
        "password=violet82",
    ];
    let config = r.join(".cosveil/config.toml");
    let state = r.join(".cosveil/shadow-state.json");
    let (old_config, old_state) = (file(&config), file(&state));
    // Even a successful seal/open pair must recover these *exact* updated bytes.
    let bad_seal = f.var("wrong-plaintext");
    let refused = cli(r, &mask, &[(OPEN, &open), (SEAL, &bad_seal)]);
    assert_eq!(refused.code, 1);
    assert!(refused.stderr.contains("round-trip") && refused.stdout.is_empty());
    assert_eq!(file(&f.vault), before);
    for args in [&export[..], &mask, &["init", "--force"]] {
        for (vars, missing) in [(&read[..], SEAL), (&[(SEAL, seal.as_str())][..], OPEN)] {
            let out = cli(r, args, vars);
            assert_eq!(out.code, 1, "{}", out.combined());
            assert!(out.stderr.contains(missing), "{}", out.stderr);
            assert_eq!(file(&f.vault), before);
            assert_eq!(file(&config), old_config);
            assert_eq!(file(&state), old_state);
            assert!(!s.exists());
        }
    }
    ok(r, &export, &write);
    let exported = file(&f.vault);
    assert_ne!(exported, before);
    f.envelope(Some(LABEL));
    assert_eq!(
        value(
            ok(
                r,
                &["audit", text(&s), "--vault", text(&f.vault), "--json"],
                &read
            )
            .as_bytes()
        )["passed"],
        true
    );
    assert_eq!(
        value(
            ok(
                r,
                &[
                    "handoff",
                    "--from",
                    text(&s),
                    "--out",
                    text(&h),
                    "--vault",
                    text(&f.vault),
                    "--json"
                ],
                &read
            )
            .as_bytes()
        )["published"],
        true
    );
    assert!(!h.join(".cosveil").exists());
    assert_eq!(file(&f.vault), exported);
    let masked = ok(r, &mask, &write);
    assert!(!masked.contains("violet82"));
    let updated = file(&f.vault);
    assert_ne!(updated, exported);
    f.envelope(Some(LABEL));
    assert_eq!(
        ok(r, &["prompt", "--unmask", "--text", &masked], &read),
        "password=violet82"
    );
    write_text(
        &s,
        &shadow_path_for(r, &s, "payroll.sql"),
        "SELECT velrik_id FROM velrik_batch WHERE velrik_id = 2;\n",
    );
    ok(r, &["restore", "--from", text(&s), "--dry-run"], &read);
    ok(r, &["restore", "--from", text(&s), "--apply"], &read);
    assert_eq!(
        fs::read_to_string(r.join("payroll.sql")).unwrap(),
        "SELECT payroll_id FROM payroll_batch WHERE payroll_id = 2;\n"
    );
    assert_eq!(file(&f.vault), updated);
    ok(r, &["init", "--force"], &write);
    assert_ne!(file(&f.vault), updated);
    f.envelope(Some(LABEL));
    ok(r, &["vault", "unlock"], &read);
    assert!(!Vault::load(r)
        .unwrap()
        .l1_tokens
        .contains_original("violet82"));
}

#[test]
fn provider_failures_mismatches_and_invalid_commands_are_nonmutating_and_redacted() {
    let f = Fixture::new();
    let r = &f.repo;
    let original = file(&f.vault);
    for mode in ["empty", "fail", "oversize", "noisy"] {
        let out = cli(r, &["vault", "lock", "--external"], &[(SEAL, &f.var(mode))]);
        assert_eq!(out.code, 1, "{}", out.combined());
        assert!(!out.combined().contains("PRIVATE"));
        assert_eq!(file(&f.vault), original);
    }
    for raw in [
        "",
        "   ",
        " []",
        "[null]",
        r#"["","arg"]"#,
        r#"["program","\u0000"]"#,
        "[broken",
        "nonexistent provider --as-one-path",
    ] {
        assert_eq!(
            cli(r, &["vault", "lock", "--external"], &[(SEAL, raw)]).code,
            1
        );
        assert_eq!(file(&f.vault), original);
    }
    for flags in [
        vec!["--external", "--passphrase-env", "VAR"],
        vec!["--seal-cmd", "anything", "--passphrase-file", "file"],
        vec!["--seal-arg", "--flag"],
        vec!["--provider-label", "display"],
    ] {
        let mut args = vec!["vault", "lock"];
        args.extend(flags);
        assert_eq!(cli(r, &args, &[]).code, 2);
    }
    for flags in [
        vec!["--open-arg", "--flag"],
        vec!["--open-cmd", "unused", "--passphrase-env", "VAR"],
    ] {
        let mut args = vec!["vault", "unlock"];
        args.extend(flags);
        assert_eq!(cli(r, &args, &[]).code, 2);
    }
    ok(
        r,
        &["vault", "lock"],
        &[(PASSWORD, "v1 test key"), (SEAL, &f.var("fail"))],
    );
    let v1 = file(&f.vault);
    let calls = f.calls();
    assert_eq!(
        cli(r, &["vault", "unlock", "--open-cmd", &PYTHON], &[]).code,
        1
    );
    assert_eq!(file(&f.vault), v1);
    ok(
        r,
        &["vault", "unlock"],
        &[(PASSWORD, "v1 test key"), (OPEN, &f.var("fail"))],
    );
    assert_eq!(f.calls(), calls);
    f.explicit(true, Some(LABEL));
    let locked = file(&f.vault);
    for flags in [
        ["--passphrase-env", PASSWORD],
        ["--passphrase-file", "absent"],
    ] {
        assert_eq!(
            cli(
                r,
                &["vault", "unlock", flags[0], flags[1]],
                &[(OPEN, &f.var("open"))]
            )
            .code,
            1
        );
        assert_eq!(file(&f.vault), locked);
    }
    for mode in ["fail", "invalid", "empty", "oversize", "noisy"] {
        let out = cli(r, &["vault", "unlock"], &[(OPEN, &f.var(mode))]);
        assert_eq!(out.code, 1);
        assert!(!out.combined().contains("PRIVATE"));
        assert_eq!(file(&f.vault), locked);
    }
    let mut changed = value(&locked);
    let mut payload = hex::decode(changed["payload_hex"].as_str().unwrap()).unwrap();
    *payload.last_mut().unwrap() ^= 1; // provider emits plaintext, then exits unsuccessfully
    changed["payload_hex"] = hex::encode(payload).into();
    let damaged = changed.to_string();
    fs::write(&f.vault, &damaged).unwrap();
    let out = cli(r, &["vault", "unlock"], &[(OPEN, &f.var("open"))]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.is_empty());
    assert_eq!(file(&f.vault), damaged.as_bytes());
    assert!(!f.vault.with_file_name("vault.json.write-lock").exists());
}

#[test]
fn damaged_headers_and_command_fields_are_never_instructions() {
    let f = Fixture::new();
    let seal = f.var("seal");
    for bad in ["", "has spaces", "path/exec", "é", &"x".repeat(65)] {
        let out = cli(
            &f.repo,
            &["vault", "lock", "--external", "--provider-label", bad],
            &[(SEAL, &seal)],
        );
        assert_eq!(out.code, 1);
        assert!(f.calls().is_empty());
    }
    f.explicit(true, None);
    let valid = f.envelope(None);
    let before = f.calls();
    let open = f.var("open");
    let mut damaged = vec![
        br#"{"provider":"external"}"#.to_vec(),
        br#"{"payload_hex":"00"}"#.to_vec(),
        br#"{"payload_hex":"a"#.to_vec(),
        br#"{"provider":"ext"#.to_vec(),
    ];
    for field in ["seal_cmd", "open_cmd", "command"] {
        let mut v = valid.clone();
        v[field] = json!(f.args("fail"));
        damaged.push(v.to_string().into_bytes());
    }
    for (field, bad) in [
        ("format_version", json!(1)),
        ("provider", json!("other")),
        ("provider_label", Value::Null),
        ("provider_label", json!("bad\nlabel")),
        ("payload_hex", json!("a")),
        ("payload_hex", json!("AA")),
        ("payload_hex", json!("")),
    ] {
        let mut v = valid.clone();
        v[field] = bad;
        damaged.push(v.to_string().into_bytes());
    }
    for bytes in damaged {
        fs::write(&f.vault, &bytes).unwrap();
        for args in [
            &["vault", "status", "--json"][..],
            &["vault", "unlock"],
            &["init", "--force"],
        ] {
            assert_eq!(cli(&f.repo, args, &[(OPEN, &open), (SEAL, &seal)]).code, 1);
            assert_eq!(file(&f.vault), bytes);
            assert_eq!(f.calls(), before);
        }
    }
}

#[test]
fn audit_finds_renamed_external_envelopes_without_running_anything() {
    let f = Fixture::new();
    f.explicit(true, None);
    let artifact = f.dir.path().join("artifact");
    fs::create_dir(&artifact).unwrap();
    let names = ["ext.bak", "ext.txt", "ext.png"];
    for name in names {
        fs::copy(&f.vault, artifact.join(name)).unwrap();
    }
    let before = f.calls();
    let out = cli(
        &f.repo,
        &[
            "audit",
            text(&artifact),
            "--json",
            "--allow-opaque-ext",
            "png",
        ],
        &[(OPEN, &f.var("fail"))],
    );
    assert_eq!(out.code, 2);
    let report = value(out.stdout.as_bytes());
    for name in names {
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["file"] == name
                    && item["severity"] == "critical"
                    && item["category"] == "vault_leak"),
            "{}",
            name
        );
    }
    assert_eq!(f.calls(), before);
}

#[test]
fn failed_init_publication_rolls_back_identical_external_bytes() {
    let f = Fixture::new();
    run_git(&f.repo, &["init", "-q"]);
    ok(&f.repo, &["init"], &[]);
    let config = f.repo.join(".cosveil/config.toml");
    let saved_config = [b"# operator's custom settings\n".as_slice(), &file(&config)].concat();
    fs::write(&config, &saved_config).unwrap();
    f.explicit(true, Some(LABEL));
    let before = file(&f.vault);
    let ignore = f.repo.join(".gitignore");
    let original_ignore = b"\xef\xbb\xbf*.tmp\r\n!.cosveil/vault.json"; // BOM, CRLF, no final newline
    fs::write(&ignore, original_ignore).unwrap();
    // A directory cannot be replaced by the atomic state-file publication.
    let state = f.repo.join(".cosveil/shadow-state.json");
    fs::rename(&state, f.dir.path().join("original-state")).unwrap();
    fs::create_dir(&state).unwrap();
    let calls = f.calls();
    let out = cli(
        &f.repo,
        &["init", "--force"],
        &[(OPEN, &f.var("open")), (SEAL, &f.var("seal"))],
    );
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("shadow-state.json"), "{}", out.stderr);
    assert!(f.calls()[calls.len()..].lines().any(|s| s == "seal"));
    assert_eq!(file(&f.vault), before);
    assert_eq!(file(&config), saved_config);
    assert_eq!(file(&ignore), original_ignore);
    assert!(!f.vault.with_file_name("vault.json.write-lock").exists());
    assert!(!f.vault.with_file_name("init.write-lock").exists());
}

#[test]
fn failed_force_init_seal_removes_new_gitignore() {
    let f = Fixture::new();
    run_git(&f.repo, &["init", "-q"]);
    ok(&f.repo, &["init"], &[]);
    f.explicit(true, None);
    let original = file(&f.vault);
    let ignore = f.repo.join(".gitignore");
    fs::remove_file(&ignore).unwrap();
    let out = cli(
        &f.repo,
        &["init", "--force"],
        &[(OPEN, &f.var("open")), (SEAL, &f.var("fail"))],
    );
    assert_eq!(out.code, 1);
    assert!(
        f.calls().lines().any(|call| call == "fail"),
        "init must reach the seal operation"
    );
    assert!(!ignore.exists());
    assert_eq!(file(&f.vault), original);
    assert!(!f.vault.with_file_name("init.write-lock").exists());
}

#[cfg(windows)]
#[test]
fn failed_export_state_publication_restores_old_envelope_shadow_and_state() {
    use std::os::windows::fs::OpenOptionsExt;
    let f = Fixture::new();
    let r = &f.repo;
    let s = f.dir.path().join("shadow");
    run_git(r, &["init", "-q"]);
    write_text(r, "record.txt", "old baseline\n");
    ok(r, &["init"], &[]);
    f.explicit(true, Some(LABEL));
    let (open, seal) = (f.var("open"), f.var("seal"));
    let vars = [(OPEN, open.as_str()), (SEAL, seal.as_str())];
    let export = ["export", "--out", text(&s), "--force"];
    ok(r, &export, &vars);
    let state = r.join(".cosveil/shadow-state.json");
    let (encrypted, published) = (file(&f.vault), file(&state));
    write_text(&s, "record.txt", "unpublished shadow edit\n");
    write_text(r, "settings.properties", "db.password=fixtureOnlyValue\n");
    let hold = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&state)
        .unwrap();
    let refused = cli(r, &export, &vars);
    drop(hold);
    assert_eq!(refused.code, 1);
    assert!(refused.stderr.contains("shadow-state.json"));
    assert_eq!(file(&f.vault), encrypted);
    assert_eq!(file(&state), published);
    assert_eq!(file(&s.join("record.txt")), b"unpublished shadow edit\n");
}
