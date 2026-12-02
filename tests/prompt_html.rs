mod common;
use common::{load_vault, read_text, run_cosveil, shadow_path_for, write_text, CliOutput};
use cosveil::config::{vault_path, Config};
use cosveil::types::AnonymizationLevel;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::TempDir;

// A link guard must fail closed at non-inspectable ancestors. Use a fixture
// volume we can actually inspect, not a sandbox's partially accessible %TEMP%.
fn temp() -> TempDir {
    TempDir::new_in(std::env::current_exe().unwrap().parent().unwrap()).unwrap()
}
fn repo() -> TempDir {
    let t = temp();
    // Isolate ignore lookup from the enclosing build/repository directory.
    common::run_git(t.path(), &["init", "-q"]);
    t
}

fn ok(args: &[&str], cwd: &Path) -> String {
    let out = run_cosveil(args, Some(cwd));
    out.assert_success("prompt/report");
    out.stdout
}

fn stdin(args: &[&str], cwd: &Path, text: &str) -> CliOutput {
    let mut p = Command::new(env!("CARGO_BIN_EXE_cosveil"))
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    let out = p.wait_with_output().unwrap();
    CliOutput {
        code: out.status.code().unwrap(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

#[test]
fn prompt_validates_direction_input_and_update_contract() {
    let tmp = temp();
    for args in [
        vec!["prompt", "--text", "x"],
        vec!["prompt", "--mask", "--unmask", "--text", "x"],
        vec!["prompt", "--mask", "--file", "a", "--text", "x"],
        vec!["prompt", "--unmask", "--update-vault", "--text", "x"],
    ] {
        assert_eq!(run_cosveil(&args, Some(tmp.path())).code, 2);
    }
}

#[test]
fn l1_masks_known_bare_password_and_fresh_literals_without_implicit_persistence() {
    let tmp = repo();
    let r = tmp.path();
    write_text(r, "settings.properties", "db.password=orchid71\n");
    ok(&["init"], r);
    let bytes = fs::read(vault_path(r)).unwrap();
    let v = load_vault(r);
    let real = "請核對`orchid71`與AKIAIOSFODNN7EXAMPLE的差異。\r\nMail dev@relay.corp. Connect to 10.23.45.67. Use ledger.team.corp.\nUse password=violet82; repeat violet82, not violet823.";
    let args = ["prompt", "--mask", "--level", "l1"];
    let out = stdin(&args, r, real);
    out.assert_success("stdin L1");
    assert!(out
        .stdout
        .contains(v.l1_tokens.get_forward("orchid71").unwrap()));
    assert!(out.stdout.contains("not violet823.") && !out.stdout.contains("repeat violet82,"));
    for value in [
        "orchid71",
        "AKIAIOSFODNN7EXAMPLE",
        "dev@relay.corp",
        "10.23.45.67",
        "ledger.team.corp",
    ] {
        assert!(!out.stdout.contains(value), "unmasked {}", value);
    }
    assert_eq!(stdin(&args, r, real).stdout, out.stdout);
    assert_eq!(fs::read(vault_path(r)).unwrap(), bytes);
    assert_ne!(
        stdin(&["prompt", "--unmask", "--level", "l1"], r, &out.stdout).stdout,
        real
    );
    let saved = stdin(
        &["prompt", "--mask", "--level", "l1", "--update-vault"],
        r,
        real,
    );
    saved.assert_success("save new L1 pairs");
    assert_eq!(saved.stdout, out.stdout);
    let updated = fs::read(vault_path(r)).unwrap();
    assert_ne!(updated, bytes);
    assert_eq!(
        stdin(&["prompt", "--unmask", "--level", "l1"], r, &saved.stdout).stdout,
        real
    );
    assert_eq!(fs::read(vault_path(r)).unwrap(), updated);
}

#[test]
fn l2_uses_config_then_latest_export_keeps_markdown_paths_and_only_reverses_its_level() {
    let (repo, shadow) = (repo(), temp());
    let r = repo.path();
    let mut cfg = Config::default();
    cfg.stem_glossary.insert("payroll".into(), "velrik".into());
    cfg.save(r).unwrap();
    write_text(
        r,
        "docs/payroll.sql",
        "SELECT payroll_id FROM payroll_batch;\n",
    );
    ok(&["init"], r);
    let real = "請檢查`PayrollBatch`：docs\\payroll.sql\r\n```sql\r\nSELECT payroll_id FROM payroll_batch;\r\n```\r\n";
    let masked = "請檢查`VelrikBatch`：docs\\velrik.sql\r\n```sql\r\nSELECT velrik_id FROM velrik_batch;\r\n```\r\n";
    let p = shadow.path().join("prompt.md");
    let out = shadow.path().join("prompt-for-review.md");
    fs::write(&p, real).unwrap();
    assert!(ok(
        &[
            "prompt",
            "--mask",
            "--file",
            p.to_str().unwrap(),
            "--out",
            out.to_str().unwrap()
        ],
        r
    )
    .is_empty());
    assert_eq!(fs::read_to_string(&out).unwrap(), masked);
    assert_eq!(fs::read_to_string(&p).unwrap(), real);
    let reply = "validateVelrikBatch and CV_VELRIK_ITEMS";
    assert_eq!(
        ok(&["prompt", "--unmask", "--text", reply], r),
        "validatePayrollBatch and CV_PAYROLL_ITEMS"
    );
    let s = shadow.path().join("export");
    ok(
        &["export", "--level", "l1", "--out", s.to_str().unwrap()],
        r,
    );
    assert_eq!(ok(&["prompt", "--unmask", "--text", reply], r), reply);
    assert_eq!(
        ok(&["prompt", "--mask", "--level", "l2", "--text", real], r),
        masked
    );
}

#[test]
fn l3_chat_matches_emitted_cross_file_roles_locals_paths_and_ai_compounds() {
    let (repo, shadow) = (repo(), temp());
    let (r, s) = (repo.path(), shadow.path());
    write_text(r,"model/engine.go","package model\ntype SpreadQuote struct { EdgeAmount int }\nconst DefaultLimit = 5\nfunc BuildSpreadQuote(localMargin int) SpreadQuote { return SpreadQuote{EdgeAmount: localMargin} }\n");
    let go_collision = "package model\ntype entry struct { zorbix int }\nfunc wrap(zorbix int) entry { return entry{zorbix: zorbix} }\n";
    write_text(r, "model/entry.go", go_collision);
    write_text(
        r,
        "model/lookup.go",
        "package model\nfunc ReadCost() int { return BuildSpreadQuote(DefaultLimit).EdgeAmount }\n",
    );
    write_text(
        r,
        "app/TicketDesk.java",
        "package app; public class TicketDesk { public int quoteRate() { return 7; } }\n",
    );
    write_text(
        r,
        "app/Reader.java",
        "package app; class Reader { int lookup(TicketDesk desk) { return desk.quoteRate(); } }\n",
    );
    ok(&["init"], r);
    ok(
        &["export", "--level", "l3", "--out", s.to_str().unwrap()],
        r,
    );
    let v = load_vault(r);
    let alias =
        |role: &str, orig: &str| v.l3_definitions[role].get_forward(orig).unwrap().to_owned();
    let (ty, field, fun, var, jtype, method) = (
        alias("CvType", "SpreadQuote"),
        alias("CvFld", "EdgeAmount"),
        alias("CvFn", "BuildSpreadQuote"),
        alias("CvVar", "DefaultLimit"),
        alias("CvType", "TicketDesk"),
        alias("cvFn", "quoteRate"),
    );
    let local = v.l3_symbols.get_forward("localMargin").unwrap();
    let java_path = shadow_path_for(r, s, "app/TicketDesk.java");
    let go_body = read_text(s, &shadow_path_for(r, s, "model/engine.go"));
    for token in [&ty, &field, &fun, &var, local] {
        assert!(go_body.contains(token), "{}", go_body);
    }
    assert!(read_text(s, &shadow_path_for(r, s, "model/lookup.go")).contains(&field));
    assert!(read_text(s, &shadow_path_for(r, s, "app/Reader.java")).contains(&method));
    let vault_bytes = fs::read(vault_path(r)).unwrap();
    let real = "看`SpreadQuote`與 app/TicketDesk.java。\n```java\nnew TicketDesk().quoteRate();\n```\n```go\nBuildSpreadQuote(localMargin).EdgeAmount + DefaultLimit\n```";
    let masked = format!(
        "看`{}`與 {}。\n```java\nnew {}().{}();\n```\n```go\n{}({}).{} + {}\n```",
        ty, java_path, jtype, method, fun, local, field, var
    );
    assert_eq!(
        ok(
            &[
                "prompt",
                "--repo",
                r.to_str().unwrap(),
                "--mask",
                "--text",
                real
            ],
            s
        ),
        masked
    );
    assert_eq!(ok(&["prompt", "--unmask", "--text", &masked], r), real);
    assert_eq!(
        ok(
            &[
                "prompt",
                "--mask",
                "--text",
                "`BuildSpreadQuote(DefaultLimit).EdgeAmount`"
            ],
            r
        ),
        format!("`{}({}).{}`", fun, var, field)
    );
    let snippet = format!("```go\n{}```", go_collision);
    assert_eq!(
        ok(&["prompt", "--mask", "--text", &snippet], r),
        format!(
            "```go\n{}```",
            read_text(s, &shadow_path_for(r, s, "model/entry.go"))
        )
    );
    let ai = format!("validate{}Batch and {}Builder", ty, jtype);
    assert_eq!(
        ok(&["prompt", "--unmask", "--text", &ai], r),
        "validateSpreadQuoteBatch and TicketDeskBuilder"
    );
    let camel = format!("testC{}Batch", &method[1..]);
    assert_eq!(
        ok(&["prompt", "--unmask", "--text", &camel], r),
        "testQuoteRateBatch"
    );
    for level in ["l1", "l2"] {
        assert_eq!(
            ok(&["prompt", "--unmask", "--level", level, "--text", &ai], r),
            ai
        );
        assert!(!ok(
            &[
                "prompt",
                "--mask",
                "--level",
                level,
                "--text",
                "app/TicketDesk.java"
            ],
            r
        )
        .contains(&jtype));
    }
    assert_eq!(fs::read(vault_path(r)).unwrap(), vault_bytes);
}

#[test]
fn latest_l3_only_offers_emitted_aliases_and_fences_disambiguate_languages() {
    let (repo, shadow) = (repo(), temp());
    let (r, s) = (repo.path(), shadow.path());
    write_text(
        r,
        "PriceBook.java",
        "public class PriceBook { public long subtract(long n) { return n; } }\n",
    );
    write_text(
        r,
        "book.go",
        "package book\nfunc PriceBook() int { return 1 }\n",
    );
    ok(&["init"], r);
    ok(
        &["export", "--level", "l3", "--out", s.to_str().unwrap()],
        r,
    );
    let before = load_vault(r);
    let ty = before.l3_definitions["CvType"]
        .get_forward("PriceBook")
        .unwrap();
    let fun = before.l3_definitions["CvFn"]
        .get_forward("PriceBook")
        .unwrap();
    let retired = before.l3_definitions["cvFn"]
        .get_forward("subtract")
        .unwrap();
    let real = "```go\nPriceBook()\n```\n```java\nnew PriceBook()\n```";
    assert_eq!(
        ok(&["prompt", "--mask", "--text", real], r),
        format!("```go\n{}()\n```\n```java\nnew {}()\n```", fun, ty)
    );
    let ambiguous = run_cosveil(
        &["prompt", "--mask", "--text", "Explain PriceBook"],
        Some(r),
    );
    assert_eq!(ambiguous.code, 1);
    assert!(ambiguous.stdout.is_empty() && ambiguous.stderr.contains("ambiguous L3"));
    write_text(r,"NewUse.java","import java.math.BigDecimal;\nclass NewUse { BigDecimal apply(BigDecimal a) { return a.subtract(a); } }\n");
    ok(
        &["export", "--level", "l3", "--out", s.to_str().unwrap()],
        r,
    );
    assert_eq!(
        ok(&["prompt", "--mask", "--text", "subtract"], r),
        "subtract"
    );
    assert_eq!(
        ok(&["prompt", "--unmask", "--text", retired], r),
        "subtract"
    );
}

#[test]
fn l3_before_first_export_previews_the_actual_engine_without_saving_an_index() {
    let (repo, shadow) = (repo(), temp());
    let (r, s) = (repo.path(), shadow.path());
    let mut cfg = Config::default();
    cfg.default_level = AnonymizationLevel::L3;
    cfg.save(r).unwrap();
    write_text(
        r,
        "PriceBook.java",
        "public class PriceBook { long subtract(long totalCost) { return totalCost - 1; } }\n",
    );
    ok(&["init"], r);
    let before = fs::read(vault_path(r)).unwrap();
    let real = "PriceBook.java: subtract(totalCost)";
    let preview = ok(&["prompt", "--mask", "--text", real], r);
    assert!(
        preview.contains("CvType") && preview.contains("cvFn") && preview.contains("cvSym"),
        "{}",
        preview
    );
    assert_eq!(ok(&["prompt", "--unmask", "--text", &preview], r), real);
    assert_eq!(fs::read(vault_path(r)).unwrap(), before);
    ok(&["export", "--out", s.to_str().unwrap()], r);
    assert_eq!(ok(&["prompt", "--mask", "--text", real], r), preview);
}

#[test]
fn html_clean_and_dirty_certificates_keep_stdout_contract_and_count_approved_binaries() {
    let t = temp();
    let r = t.path().join("delivery");
    fs::create_dir(&r).unwrap();
    let p = t.path().join("certificate.html");
    let args = [
        "audit",
        r.to_str().unwrap(),
        "--html",
        p.to_str().unwrap(),
        "--allow-opaque-ext",
        "png",
        "--json",
    ];
    write_text(&r, "main.txt", "service status ok\n");
    fs::write(r.join("approved.png"), [0, 255, 1, 0]).unwrap();
    let clean = ok(&args, t.path());
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&clean).unwrap()["passed"],
        true
    );
    let report = fs::read_to_string(&p).unwrap();
    assert!(report.starts_with("<!doctype html>") && report.trim_end().ends_with("</html>"));
    for part in [
        "delivery",
        "PASS",
        "Files inspected</dt><dd>1",
        "Opaque files skipped</dt><dd>1",
        "default-src 'none'; style-src 'unsafe-inline';",
        "prefers-color-scheme:dark",
        "<meter",
        cosveil::VERSION,
    ] {
        assert!(report.contains(part), "missing {}", part);
    }
    for unwanted in [
        "http://",
        "https://",
        "<script",
        "<link",
        t.path().to_str().unwrap(),
    ] {
        assert!(!report.contains(unwanted));
    }
    let canary = "AuditCanaryZorblax987654";
    write_text(
        &r,
        &format!("{}.env", canary),
        &format!("api_key={}\n", canary),
    );
    write_text(&r, "notes.txt", "<script>alert(1)</script> & 中文\n");
    let dirty = run_cosveil(&args, Some(t.path()));
    assert_eq!(dirty.code, 2, "{}", dirty.combined());
    let report = fs::read_to_string(&p).unwrap();
    for part in [
        "FAIL",
        "secret",
        "[redacted; pass --show-snippets to inspect locally]",
        "[private file",
        "High",
    ] {
        assert!(report.contains(part), "missing {}", part);
    }
    for secret in [canary, "alert(1)", "<script>", "api_key="] {
        assert!(!report.contains(secret));
    }
    let mut local = args.to_vec();
    local.push("--show-snippets");
    assert_eq!(run_cosveil(&local, Some(t.path())).code, 2);
    let shown = fs::read_to_string(&p).unwrap();
    assert!(
        shown.contains(canary) && shown.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp;")
    );
    assert!(!shown.contains("<script>"));
    // Even the target label is untrusted: a detector value repeated in the
    // directory name must not reappear at the top of a redacted certificate.
    let named = t.path().join(format!("{}-shadow", canary));
    fs::rename(&r, &named).unwrap();
    assert_eq!(
        run_cosveil(
            &[
                "audit",
                named.to_str().unwrap(),
                "--html",
                p.to_str().unwrap()
            ],
            None
        )
        .code,
        2
    );
    let hidden = fs::read_to_string(p).unwrap();
    assert!(hidden.contains("[private target]") && !hidden.contains(canary));
}

#[test]
fn new_outputs_cannot_overwrite_metadata_or_follow_a_linked_parent() {
    let (repo, external) = (repo(), temp());
    let (r, e) = (repo.path(), external.path());
    ok(&["init"], r);
    let raw = fs::read(vault_path(r)).unwrap();
    assert_eq!(
        run_cosveil(
            &[
                "prompt",
                "--mask",
                "--text",
                "test",
                "--out",
                ".cosveil/vault.json"
            ],
            Some(r)
        )
        .code,
        1
    );
    let link = r.join("redirect");
    #[cfg(windows)]
    assert!(Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&link)
        .arg(e)
        .output()
        .unwrap()
        .status
        .success());
    #[cfg(unix)]
    std::os::unix::fs::symlink(e, &link).unwrap();
    write_text(e, "keep.txt", "untouched");
    let bad = link.join("keep.txt");
    assert_eq!(
        run_cosveil(
            &[
                "prompt",
                "--mask",
                "--update-vault",
                "--text",
                "db=10.22.33.44",
                "--out",
                bad.to_str().unwrap()
            ],
            Some(r)
        )
        .code,
        1
    );
    assert_eq!(
        run_cosveil(
            &[
                "audit",
                e.to_str().unwrap(),
                "--html",
                bad.to_str().unwrap()
            ],
            Some(r)
        )
        .code,
        1
    );
    assert_eq!(read_text(e, "keep.txt"), "untouched");
    assert_eq!(fs::read(vault_path(r)).unwrap(), raw);
}

#[test]
fn prompt_masks_cjk_assignments_and_complete_typed_fences_at_all_levels() {
    // A bare mention precedes its declaration; fence boundaries use CRLF and
    // two different delimiters. Closing punctuation must not join a credential.
    let input = concat!("my secret pass; 請看password=\"orchid72\"。\r\n",
        "```java\r\nString password = \"\"\"\r\n    night-lotus\r\n    second-petal\r\n    \"\"\";\r\n```\r\n",
        "請看secret='petal\\'hidden'。\r\n",
        "~~~properties\r\npassword my secret pass\r\n~~~\r\n",
        "```go\r\npassword := `river\nstone`\r\n```\r\n");
    for level in ["l1", "l2", "l3"] {
        // Do not let an earlier level teach a later level these credentials.
        let t = repo();
        let r = t.path();
        ok(&["init"], r);
        let masked = stdin(
            &["prompt", "--mask", "--level", level, "--update-vault"],
            r,
            input,
        );
        masked.assert_success(level);
        assert!(masked.stdout.contains("請看password=\"COSVEIL_PASS_"));
        for hidden in [
            "orchid72",
            "night-lotus",
            "second-petal",
            "my secret pass",
            "river\nstone",
            "hidden",
        ] {
            assert!(!masked.stdout.contains(hidden), "{}: {}", level, hidden);
        }
        let out = stdin(&["prompt", "--unmask", "--level", level], r, &masked.stdout);
        out.assert_success(level);
        assert_eq!(
            out.stdout, input,
            "must reverse all original bytes at {}",
            level
        );
    }
}

fn refused(out: CliOutput) {
    assert_eq!(out.code, 1, "{}", out.combined());
    assert!(out.stdout.is_empty(), "no partial output on refusal");
}

#[test]
fn prompt_refuses_private_paths_and_pasted_or_renamed_payloads_before_output() {
    let t = repo();
    let r = t.path();
    ok(&["init"], r);
    let original = fs::read(vault_path(r)).unwrap();
    let raw = std::str::from_utf8(&original).unwrap();
    let envelope = r#"{"cosveil_vault_encrypted":true,"ciphertext_hex":"00","tag_hex":"00"}"#;
    for text in [
        raw,
        envelope,
        &format!("Please review:\n```json\n{}\n```", raw),
        r#"{"cosveil_vault_encr\u0079pted":true}"#,
    ] {
        refused(stdin(&["prompt", "--mask", "--update-vault"], r, text));
        write_text(r, "unrelated.txt", text);
        refused(run_cosveil(
            &[
                "prompt",
                "--mask",
                "--file",
                "unrelated.txt",
                "--out",
                "never-written.md",
            ],
            Some(r),
        ));
    }
    for path in [
        ".cosveil/config.toml",
        ".cosveil/vault.json",
        ".cosveil/shadow-state.json",
        "vault.json",
        "shadow-state.json",
    ] {
        if !path.starts_with('.') {
            write_text(r, path, "synthetic plain text");
        }
        refused(run_cosveil(&["prompt", "--mask", "--file", path], Some(r)));
    }
    fs::hard_link(r.join(".cosveil/config.toml"), r.join("private-alias.md")).unwrap();
    refused(run_cosveil(
        &["prompt", "--mask", "--file", "private-alias.md"],
        Some(r),
    ));
    assert!(!r.join("never-written.md").exists());
    assert_eq!(fs::read(vault_path(r)).unwrap(), original);
}

#[test]
fn output_aliases_and_shareable_trees_are_refused_without_mutation() {
    let t = repo();
    let (r, base) = (t.path(), temp());
    write_text(r, "book.sql", "SELECT 1;\n");
    ok(&["init"], r);
    let reserved = r.join("local-only.md");
    write_text(r, "local-only.md", "password=fresh-synthetic-secret");
    let raw = fs::read(vault_path(r)).unwrap();
    fs::hard_link(&reserved, r.join("another-name.md")).unwrap();
    let mut names = vec!["local-only.md", "./local-only.md", "another-name.md"];
    if cfg!(windows) {
        names.push("LOCAL-ONLY.MD");
    }
    for out in names {
        refused(run_cosveil(
            &[
                "prompt",
                "--mask",
                "--update-vault",
                "--file",
                "local-only.md",
                "--out",
                out,
            ],
            Some(r),
        ));
    }
    assert_eq!(
        fs::read_to_string(&reserved).unwrap(),
        "password=fresh-synthetic-secret"
    );
    assert_eq!(fs::read(vault_path(r)).unwrap(), raw);

    let shadow = base.path().join("shadow");
    let handoff = base.path().join("handoff");
    let s = shadow.to_str().unwrap();
    let h = handoff.to_str().unwrap();
    ok(&["export", "--out", s, "--only", "book.sql"], r);
    ok(&["handoff", "--from", s, "--out", h], r);
    // A later export must not remove the earlier shadow from the protection set.
    let second = base.path().join("later");
    ok(
        &[
            "export",
            "--out",
            second.to_str().unwrap(),
            "--only",
            "book.sql",
        ],
        r,
    );
    let protected = fs::read(vault_path(r)).unwrap();
    let state_path = r.join(".cosveil/shadow-state.json");
    let state = fs::read(&state_path).unwrap();
    for tree in [&shadow, &handoff, &second] {
        let snap = common::snapshot_tree(tree, false, false);
        let new_file = tree.join("reply.md");
        let existing = tree.join("book.sql");
        for dest in [&new_file, &existing] {
            let f = dest.to_str().unwrap();
            refused(run_cosveil(
                &["prompt", "--unmask", "--text", "private", "--out", f],
                Some(r),
            ));
            refused(run_cosveil(
                &["audit", tree.to_str().unwrap(), "--html", f],
                Some(r),
            ));
        }
        assert_eq!(common::snapshot_tree(tree, false, false), snap);
    }
    let nested = shadow.join("published");
    let fail = run_cosveil(
        &["handoff", "--from", s, "--out", nested.to_str().unwrap()],
        Some(r),
    );
    assert_eq!(fail.code, 1);
    assert!(!nested.exists());
    // Sibling directory sharing a prefix is not part of a protected tree.
    let sibling = base.path().join("shadow-private.md");
    ok(
        &[
            "prompt",
            "--unmask",
            "--text",
            "ok",
            "--out",
            sibling.to_str().unwrap(),
        ],
        r,
    );
    assert_eq!(fs::read_to_string(sibling).unwrap(), "ok");
    assert_eq!(fs::read(vault_path(r)).unwrap(), protected);
    assert_eq!(fs::read(state_path).unwrap(), state);
}

#[test]
fn certificate_cannot_repeat_decoded_json_or_java_credential_in_a_location() {
    let t = temp();
    let dir = t.path().join("orchid72");
    fs::create_dir(&dir).unwrap();
    write_text(&dir, "orchid72.json", r#"{"password":"or\u0063hid72"}"#);
    write_text(
        &dir,
        "violet82.java",
        r#"class A { String password = "vi\uu006flet82"; }"#,
    );
    let report = t.path().join("certificate.html");
    let args = [
        "audit",
        dir.to_str().unwrap(),
        "--html",
        report.to_str().unwrap(),
    ];
    assert_eq!(run_cosveil(&args, Some(t.path())).code, 2);
    let html = fs::read_to_string(&report).unwrap();
    for secret in ["orchid72", "violet82", r"or\u0063hid72", r"vi\uu006flet82"] {
        assert!(
            !html.contains(secret),
            "private spelling reached redacted HTML"
        );
    }
    assert!(html.contains("[private target]") && html.contains("[private file"));
    let mut local = args.to_vec();
    local.push("--show-snippets");
    assert_eq!(run_cosveil(&local, Some(t.path())).code, 2);
    let html = fs::read_to_string(report).unwrap();
    assert!(html.contains("orchid72.json") && html.contains("violet82.java"));
}

fn fresh_prompt_round_trip(level: &str, input: &str, private: &[&str]) -> String {
    let t = repo();
    let r = t.path();
    ok(&["init"], r);
    let before = fs::read(vault_path(r)).unwrap();
    let args = ["prompt", "--mask", "--level", level];
    let first = stdin(&args, r, input);
    first.assert_success(level);
    for value in private {
        assert!(
            !first.stdout.contains(value),
            "{} left an unmasked credential",
            level
        );
    }
    assert_eq!(fs::read(vault_path(r)).unwrap(), before);
    let saved = stdin(
        &["prompt", "--mask", "--level", level, "--update-vault"],
        r,
        input,
    );
    saved.assert_success(level);
    assert_eq!(saved.stdout, first.stdout);
    let back = stdin(&["prompt", "--unmask", "--level", level], r, &saved.stdout);
    back.assert_success(level);
    assert_eq!(
        back.stdout.as_bytes(),
        input.as_bytes(),
        "{} must restore the original spelling",
        level
    );
    first.stdout
}

#[test]
fn prompt_go_short_declarations_mask_quoted_and_raw_values() {
    for (idx, level) in ["l1", "l2", "l3"].iter().enumerate() {
        let quoted = format!("alderbloom{}71", idx);
        let raw = format!("duskpetal{}82", idx);
        let input = format!("Recheck {} and {}.\r\n~~~go\r\npackage main\r\nfunc main() {{\r\n  password := \"{}\"\r\n  apiKey := `{}`\r\n  _, _ = password, apiKey\r\n}}\r\n~~~\r\n", quoted,raw,quoted,raw);
        let out = fresh_prompt_round_trip(level, &input, &[&quoted, &raw]);
        assert!(
            out.contains(":= \"COSVEIL_PASS_") && out.contains(":= `COSVEIL_SECRET_"),
            "Go delimiters must survive at {}",
            level
        );
    }
}

#[test]
fn prompt_yaml_scalar_masks_body_not_header_indentation_or_siblings() {
    for (index, level) in ["l1", "l2", "l3"].iter().enumerate() {
        let mut input = String::from("~~~yaml\r\n");
        let mut secrets = Vec::new();
        let mut headers = Vec::new();
        for (i, indicator) in ["|", ">", "|-", "|+", ">-", ">+", "|2", ">-2", "|2+", ">9-"]
            .iter()
            .enumerate()
        {
            let value = format!("mosslark{}x{}71", index, i);
            let second = format!("fennelray{}x{}82", index, i);
            let key = if i % 2 == 0 { "password" } else { "'password'" };
            let decorators = if i == 0 { "&saved !!str " } else { "" };
            let header = format!(
                "    {}: {}{} # keep this header",
                key, decorators, indicator
            );
            let pad = if *indicator == ">9-" { 13 } else { 6 };
            input.push_str(&format!(
                "  - entry: ok\r\n{}\r\n\r\n{}{}\r\n{}  {}\r\n    visible: keep\r\n",
                header,
                " ".repeat(pad),
                value,
                " ".repeat(pad),
                second
            ));
            secrets.push(value);
            secrets.push(second);
            headers.push((header, pad));
        }
        let split = format!("willowmist{}64", index);
        input.push_str(&format!(
            "  - password: # the header is on its own line\r\n      |2-\r\n      {}\r\n",
            split
        ));
        input.push_str("~~~\r\n");
        input.push_str(&secrets.join("; "));
        input.push_str(&format!("; {}", split));
        let mut values: Vec<_> = secrets.iter().map(String::as_str).collect();
        values.push(&split);
        let out = fresh_prompt_round_trip(level, &input, &values);
        for (header, pad) in headers {
            let expect = format!("{}\r\n\r\n{}COSVEIL_PASS_", header, " ".repeat(pad));
            assert!(
                out.contains(&expect),
                "{} lost the YAML header or indentation at {}",
                header,
                level
            );
        }
        assert_eq!(
            out.matches("    visible: keep\r\n").count(),
            secrets.len() / 2
        );
        assert!(out.contains("      |2-\r\n      COSVEIL_PASS_"));
        assert_eq!(out.matches("COSVEIL_PASS_").count(), 2 * secrets.len() + 2);
    }
}

#[test]
fn prompt_masks_both_encoded_credentials_and_their_decoded_mentions() {
    for (idx, level) in ["l1", "l2", "l3"].iter().enumerate() {
        let json_raw = format!(r"silv\u0065rreed{}71", idx);
        let json_plain = format!("silverreed{}71", idx);
        let java_raw = format!(r"copp\uuuu0065rfern{}82", idx);
        let java_plain = format!("copperfern{}82", idx);
        let input = format!("Earlier: {}; {}.\n~~~json\n{{\"password\":\"{}\"}}\n~~~\n~~~java\nString password = \"{}\";\n~~~\nLater: {}; {}.\nAs written: {}; {}.\n",json_plain,java_plain,json_raw,java_raw,json_plain,java_plain,json_raw,java_raw);
        let out = fresh_prompt_round_trip(
            level,
            &input,
            &[&json_raw, &json_plain, &java_raw, &java_plain],
        );
        assert_eq!(
            out.matches("COSVEIL_PASS_").count(),
            8,
            "mask every occurrence at {}",
            level
        );
    }
}

#[test]
fn prompt_ambiguous_scalar_or_go_string_refuses_before_saving_or_emitting() {
    let t = repo();
    let r = t.path();
    ok(&["init"], r);
    let before = fs::read(vault_path(r)).unwrap();
    write_text(r, "private-result.md", "keep existing result");
    for input in [
        "~~~yaml\npassword: |0\n  meadowbud73\n~~~",
        "~~~yaml\npassword:|\n  meadowbud73\n~~~",
        "~~~yaml\npassword: >4-\n  meadowbud73\n~~~",
        "~~~yaml\npassword: |+\n\tmeadowbud73\n~~~",
        "~~~yaml\npassword: |\nmeadowbud73\n~~~",
        "~~~go\npassword := \"meadowbud73\n~~~",
        "~~~go\npassword := \x60meadowbud73\n~~~",
    ] {
        let out = stdin(
            &["prompt", "--mask", "--level", "l3", "--update-vault"],
            r,
            input,
        );
        assert!(!out.stderr.contains("meadowbud73"));
        refused(out);
        refused(stdin(
            &[
                "prompt",
                "--mask",
                "--level",
                "l1",
                "--update-vault",
                "--out",
                "private-result.md",
            ],
            r,
            input,
        ));
    }
    assert_eq!(fs::read(vault_path(r)).unwrap(), before);
    assert_eq!(read_text(r, "private-result.md"), "keep existing result");
}

#[test]
fn yaml_headers_are_not_credentials_in_the_audited_export() {
    let original = repo();
    let root = original.path();
    // The sequence marker changes the indentation base for an explicit |2.
    let yaml = "# public sample\nitems:\n  - password: |2 # public\n      meadowbark67\n  - password: >-\n      balsamfern28\nempty:\n  password: |\n  visible: yes\n";
    write_text(root, "config.yaml", yaml);
    write_text(
        root,
        "main.go",
        "package main\nfunc main() { password := \"clovermist19\"; _ = password }\n",
    );
    let raw = run_cosveil(&["audit", ".", "--json"], Some(root));
    assert_eq!(raw.code, 2);
    let report: serde_json::Value = serde_json::from_str(&raw.stdout).unwrap();
    for (file, line) in [("config.yaml", 4), ("config.yaml", 6), ("main.go", 2)] {
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["file"] == file
                    && f["line"] == line
                    && f["category"] == "connection_secret"),
            "missing body finding at {}:{}",
            file,
            line
        );
    }
    ok(&["init"], root);
    let other = temp();
    let shadow = other.path().join("shadow");
    ok(
        &["export", "--out", shadow.to_str().unwrap(), "--level", "l1"],
        root,
    );
    let masked = read_text(&shadow, "config.yaml");
    assert!(masked.contains("password: |2 # public\n      COSVEIL_PASS_"));
    assert!(!masked.contains("meadowbark67") && !masked.contains("balsamfern28"));
    assert!(!read_text(&shadow, "main.go").contains("clovermist19"));
    let checked = run_cosveil(&["audit", shadow.to_str().unwrap(), "--json"], Some(root));
    let report: serde_json::Value = serde_json::from_str(&checked.stdout).unwrap();
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["category"] == "connection_secret"),
        "an indicator must never be reported as a credential"
    );
}
