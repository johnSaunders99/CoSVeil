mod common;
use common::{run_cosveil, run_git, write_text};
use cosveil::{Config, Vault};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use tempfile::TempDir;

fn run(repo: &Path, args: &[&str]) -> Value {
    let o = run_cosveil(args, Some(repo));
    o.assert_success(&format!("{:?}", args));
    serde_json::from_str(&o.stdout).unwrap()
}
fn project(root: &Path) {
    write_text(
        root,
        "pom.xml",
        r#"<project><parent><groupId>org.apache.dubbo</groupId><artifactId>dubbo-parent</artifactId></parent>
<groupId>com.phoenix</groupId><artifactId>atlas-core</artifactId>
<dependencies><dependency><groupId>com.alibaba.nacos</groupId><artifactId>nacos-client</artifactId></dependency>
<dependency><groupId>cn.hutool</groupId><artifactId>hutool-core</artifactId></dependency></dependencies>
<build><plugins><plugin><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId></plugin></plugins></build></project>"#,
    );
    write_text(root,"go.mod","module github.com/dragon/phoenix\n\ngo 1.18\nrequire (\n github.com/gin-gonic/gin v1.9.0\n gorm.io/gorm v1.0.0\n)\nrequire github.com/spf13/viper v1.2.0\n");
    write_text(root,"bill.sql","CREATE TABLE orders (id INT);\nSELECT * FROM claim JOIN credit ON claim.id = credit.id;\n-- FROM commentcodename\n");
    write_text(
        root,
        "App.java",
        r#"package com.phoenix.atlas;
@Table(name = "account")
@RequestMapping("/api/merchant")
class App {
  int zhifu, dingdan, kehu, gongzi, fengkong, shenpi, caiwu, baobiao, zhanghu, shanghu, jiesuan, hetong, yuangong, chongzhi, tixian, duizhang;
  int acmepay, kxcore, config, handler, service, mapper, batch, ledger, kanban, mocha;
  int yewu, kefu, fapiao, kucun, feiyong, zichan, shuiwu, jijin, daikuan, jifen, qudao, wuliu, fukuan, tuikuan, yuqi, hegui, shenji, fawu, renshi, kaoqin, jixiao, baoxiao, caigou, quanyi, shuju, guize, jiekou, jiaose, mima, jiami, tuomin;
  int nacos, hutool, fastjson;
  String password = "CanaryPassword7722";
  String aws = "AKIAIOSFODNN7EXAMPLE";
  String sample = "literalcanary";
  // commentcanary
}"#,
    );
    write_text(root,"item.go","package main\ntype Item struct { ID int \x60json:\"customer,omitempty\" db:\"margin\"\x60 }\n");
    write_text(root,"map.xml","<mapper namespace=\"com.phoenix.ClaimMapper\"><select resultType=\"com.phoenix.Policy\"/></mapper>");
}
#[test]
fn evidence_is_scoped_deterministic_and_does_not_automatically_mask_dictionary_domains() {
    let t = TempDir::new().unwrap();
    let p = t.path();
    project(p);
    let r = run(p, &["init", "--json"]);
    let all = r["findings"].as_array().unwrap();
    let check = |t: &str, c: &str| {
        let f = all
            .iter()
            .find(|v| v["term"] == t)
            .unwrap_or_else(|| panic!("missing {}: {:?}", t, all));
        assert_eq!(f["category"], c, "{}", t);
        assert_eq!(
            f["confidence"],
            if c == "UnknownTerm" { "Medium" } else { "High" }
        );
        assert!(f["frequency"].as_u64().unwrap() > 0);
        assert!(!f["signals"].as_array().unwrap().is_empty());
    };
    for t in ["atlas", "dragon", "phoenix"] {
        check(t, "OrgOrProject");
    }
    for t in [
        "order", "claim", "account", "merchant", "policy", "margin", "customer", "credit",
    ] {
        check(t, "DomainEntity");
    }
    for t in "zhifu dingdan kehu gongzi fengkong shenpi caiwu baobiao zhanghu shanghu jiesuan hetong yuangong chongzhi tixian duizhang yewu kefu fapiao kucun feiyong zichan shuiwu jijin daikuan jifen qudao wuliu fukuan tuikuan yuqi hegui shenji fawu renshi kaoqin jixiao baoxiao caigou quanyi shuju guize jiekou jiaose mima jiami tuomin".split(' '){check(t,"PinyinInternal");}
    for t in ["acmepay", "kxcore"] {
        check(t, "UnknownTerm");
    }
    for t in [
        "config", "handler", "service", "mapper", "batch", "ledger", "kanban", "mocha",
    ] {
        assert!(!all
            .iter()
            .any(|v| v["term"] == t && v["category"] == "PinyinInternal"));
    }
    let deps = r["auto_protected_dependencies"].as_array().unwrap();
    let vault = Vault::load(p).unwrap();
    for t in [
        "dubbo", "nacos", "hutool", "fastjson", "gin", "gorm", "viper",
    ] {
        assert!(deps.contains(&json!(t)), "{}", t);
        assert!(!all.iter().any(|v| v["term"] == t));
        assert!(!vault.stems.contains_original(t));
    }
    assert!(!deps.contains(&json!("phoenix")));
    assert!(!vault.stems.contains_original("order"));
    let bundle = run(p, &["classify", "--export-prompt"]);
    assert_eq!(bundle["candidates"], r["findings"]);
    let body = bundle.to_string().to_lowercase();
    for private in [
        "canary",
        "akiaiosf",
        "app.java",
        "create table",
        "package com",
        "commentcodename",
        "vault.json",
    ] {
        assert!(!body.contains(private), "{}", private);
    }
    assert_eq!(bundle, run(p, &["classify", "--export-prompt"]));
}
fn decision(term: &str, action: &str) -> Value {
    json!({"term":term,"action":action,"semantic_type":"domain","reason":"reviewed locally"})
}
fn stdin_apply(repo: &Path, body: &str, dry: bool) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_cosveil"));
    c.current_dir(repo).args(["classify", "--apply", "-"]);
    if dry {
        c.arg("--dry-run");
    }
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
#[test]
fn bridge_validates_entire_batch_and_respects_forward_and_reverse_policy() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    project(&repo);
    run(&repo, &["init", "--json"]);
    let conf = repo.join(".cosveil").join("config.toml");
    let before = fs::read(&conf).unwrap();
    let old = t.path().join("old");
    run(&repo, &["export", "--out", old.to_str().unwrap(), "--json"]);
    let old_fake = Vault::load(&repo)
        .unwrap()
        .stems
        .get_forward("acmepay")
        .unwrap()
        .to_string();
    let decisions = json!([
        decision("merchant", "mask"),
        decision("acmepay", "protect"),
        decision("atlas", "review")
    ]);
    let response = format!(
        "Model output:\n\x60\x60\x60json\n{}\n\x60\x60\x60",
        decisions
    );
    assert!(stdin_apply(&repo, &response, true).status.success());
    assert_eq!(before, fs::read(&conf).unwrap());
    for (key, val) in [
        ("action", "pass"),
        ("semantic_type", "organization"),
        ("target", "string"),
        ("target", "kxcore"),
        ("target", "order"),
        ("term", "nacos"),
        ("term", "madeupword"),
    ] {
        let mut d = decision("merchant", "mask");
        d[key] = val.into();
        let batch = json!([decision("atlas", "review"), d]);
        assert!(!stdin_apply(&repo, &batch.to_string(), false)
            .status
            .success());
        assert_eq!(before, fs::read(&conf).unwrap());
    }
    for bad in [
        format!("{}\n[]", response),
        format!("{}\nnull", response),
        format!("{}\n{{}}", response),
        format!("[]\n{}", response),
    ] {
        assert!(!stdin_apply(&repo, &bad, false).status.success());
        assert_eq!(before, fs::read(&conf).unwrap());
    }
    assert_eq!(run_cosveil(&["classify"], Some(&repo)).code, 2);
    let duplicate = json!([
        decision("acmepay", "protect"),
        decision("acmepay", "review")
    ]);
    assert!(!stdin_apply(&repo, &duplicate.to_string(), false)
        .status
        .success());
    let o = stdin_apply(&repo, &response, false);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let cfg = Config::load(&repo).unwrap();
    assert!(cfg.protected_words.contains("acmepay"));
    assert!(cfg.stem_glossary.contains_key("merchant"));
    run(
        &repo,
        &["export", "--out", shadow.to_str().unwrap(), "--json"],
    );
    let java = fs::read_to_string(shadow.join("App.java")).unwrap();
    assert!(java.contains("acmepay"));
    assert!(!java.contains("/merchant"));
    assert!(java.contains("nacos"));
    let old_java = old.join("App.java");
    let text = fs::read_to_string(&old_java).unwrap();
    assert!(text.contains(&old_fake));
    fs::write(
        old_java,
        text.replace(
            &format!("int {},", old_fake),
            &format!("long {},", old_fake),
        ),
    )
    .unwrap();
    let restored = run_cosveil(
        &["restore", "--from", old.to_str().unwrap(), "--apply"],
        Some(&repo),
    );
    restored.assert_success("old export restore");
    assert!(fs::read_to_string(repo.join("App.java"))
        .unwrap()
        .contains("long acmepay"));
}
#[test]
fn handoff_audits_the_candidate_and_preserves_previous_output_and_local_history() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    let clean = t.path().join("clean");
    write_text(&repo, "readme.txt", "service status ok\n");
    run(&repo, &["init", "--json"]);
    run(
        &repo,
        &["export", "--out", shadow.to_str().unwrap(), "--json"],
    );
    let hand = |out: &Path, force: bool| {
        let mut a = vec![
            "handoff",
            "--from",
            shadow.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--json",
        ];
        if force {
            a.push("--force");
        }
        run_cosveil(&a, Some(&repo))
    };
    let head = run_git(&shadow, &["rev-parse", "HEAD"]);
    hand(&clean, false).assert_success("handoff");
    assert!(clean.join("readme.txt").is_file());
    assert!(!clean.join(".git").exists());
    assert_eq!(run_git(&shadow, &["rev-parse", "HEAD"]), head);
    let unrelated = t.path().join("unrelated");
    write_text(&unrelated, "keep.txt", "not yours");
    assert_ne!(hand(&unrelated, true).code, 0);
    assert_eq!(
        fs::read_to_string(unrelated.join("keep.txt")).unwrap(),
        "not yours"
    );
    // A reused pathname does not prove directory ownership.
    let moved = t.path().join("held");
    fs::rename(&clean, &moved).unwrap();
    write_text(&clean, "keep.txt", "unrelated replacement");
    assert_ne!(hand(&clean, true).code, 0);
    assert_eq!(
        fs::read_to_string(clean.join("keep.txt")).unwrap(),
        "unrelated replacement"
    );
    fs::rename(&clean, t.path().join("still-unrelated")).unwrap();
    fs::rename(&moved, &clean).unwrap();
    #[cfg(unix)]
    let refreshable = fs::metadata(&clean)
        .unwrap()
        .created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(false, |d| d.as_nanos() != 0);
    #[cfg(not(unix))]
    let refreshable = true;
    let refreshed = hand(&clean, true);
    if refreshable {
        refreshed.assert_success("refresh owned output");
    } else {
        assert_eq!(refreshed.code, 1);
        assert!(refreshed.combined().contains("fresh destination"));
        hand(&t.path().join("alternative"), false).assert_success("publish to a fresh destination");
    }
    assert!(!clean.join(".cosveil").exists());
    write_text(&clean, "previous.txt", "approved");
    write_text(&shadow, ".gitignore", "private.txt\n");
    write_text(&shadow, "private.txt", "AKIAIOSFODNN7EXAMPLE");
    let failed = hand(&clean, true);
    // Unverifiable destinations are refused before staging, even when the shadow is dirty.
    assert_eq!(
        failed.code,
        if refreshable { 2 } else { 1 },
        "{}",
        failed.combined()
    );
    assert_eq!(
        fs::read_to_string(clean.join("previous.txt")).unwrap(),
        "approved"
    );
    let fresh = t.path().join("new");
    assert_eq!(hand(&fresh, false).code, 2);
    assert!(!fresh.exists());
    assert_ne!(hand(&repo.join("inside"), true).code, 0);
    assert_ne!(hand(&shadow, true).code, 0);
    fs::remove_file(shadow.join("private.txt")).unwrap();
    write_text(&clean, "nested/.git/config", "keep");
    assert_ne!(hand(&clean, true).code, 0);
    assert!(clean.join("nested/.git/config").exists());
    write_text(&shadow, "nested/.cosveil/config.toml", "keep");
    assert_ne!(hand(&fresh, false).code, 0);
    assert!(!fresh.exists());
}
#[test]
fn status_counts_baseline_changes_commits_drift_and_missing_exports() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    let other = t.path().join("more");
    write_text(&repo, "file.txt", "ok\n");
    write_text(&repo, "old.txt", "old\n");
    run(&repo, &["init", "--json"]);
    for p in [&shadow, &other] {
        run(&repo, &["export", "--out", p.to_str().unwrap(), "--json"]);
    }
    let initial = run(&repo, &["status", "--json"]);
    assert_eq!(initial["shadows"].as_array().unwrap().len(), 2);
    for entry in initial["shadows"].as_array().unwrap() {
        assert_eq!(entry["original_drift"], 0);
        assert_eq!(entry["pending"]["modified"], 0);
    }
    write_text(&shadow, "new.txt", "added");
    run_git(&shadow, &["add", "new.txt"]);
    run_git(&shadow, &["commit", "-m", "new"]);
    fs::remove_file(shadow.join("old.txt")).unwrap();
    write_text(&shadow, "file.txt", "edited");
    write_text(&shadow, "pending.txt", "pending");
    write_text(&repo, "file.txt", "local");
    fs::rename(other, t.path().join("moved")).unwrap();
    let v = run(&repo, &["status", "--json"]);
    let all = v["shadows"].as_array().unwrap();
    assert!(all
        .iter()
        .any(|s| s["exists"] == false && s["pending"].is_null()));
    let s = all.iter().find(|s| s["exists"] == true).unwrap();
    assert_eq!(s["original_drift"], 1);
    for key in ["modified", "added", "deleted", "untracked", "extra_commits"] {
        assert_eq!(s["pending"][key], 1, "{}", key);
    }
}
#[test]
fn release_and_offline_source_contract() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for e in walkdir::WalkDir::new(root.join("src")) {
        let e = e.unwrap();
        if e.file_type().is_file() {
            assert!(
                !fs::read_to_string(e.path()).unwrap().contains("std::net"),
                "{}",
                e.path().display()
            );
        }
    }
    let flow = fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    for t in [
        "x86_64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "workflow_dispatch",
        "SHA256SUMS.txt",
    ] {
        assert!(flow.contains(t));
    }
}

#[test]
fn local_ownership_beats_external_import_prefixes_and_private_reactor_dependencies() {
    let root = TempDir::new().unwrap();
    let repo = root.path().join("repo");
    let shadow = root.path().join("shadow");
    write_text(
        &repo,
        "go.mod",
        "module github.com/atlas/phoenix\n\ngo 1.18\nrequire github.com/atlas/phoenix/sdk v1.2.0\n",
    );
    write_text(
        &repo,
        "main.go",
        "package main\nimport \"github.com/atlas/phoenix/book\"\nfunc main(){book.Run()}\n",
    );
    write_text(&repo, "book/book.go", "package book\nfunc Run(){}\n");
    write_text(&repo,"pom.xml","<project><groupId>com.phoenix</groupId><artifactId>atlas</artifactId><dependencies><dependency><artifactId>privxledger</artifactId><groupId>com.phoenix</groupId></dependency></dependencies></project>");
    let r = run(&repo, &["init", "--json"]);
    let deps = r["auto_protected_dependencies"].as_array().unwrap();
    for t in ["atlas", "phoenix", "privxledger"] {
        assert!(!deps.contains(&json!(t)));
    }
    run(
        &repo,
        &["export", "--out", shadow.to_str().unwrap(), "--json"],
    );
    let gomod = fs::read_to_string(shadow.join("go.mod")).unwrap();
    let module = gomod
        .lines()
        .next()
        .unwrap()
        .strip_prefix("module ")
        .unwrap();
    assert!(!module.contains("phoenix"));
    assert!(!module.contains("atlas"));
    assert!(module.starts_with("github.com/"));
    let main = fs::read_to_string(shadow.join("main.go")).unwrap();
    assert!(main.contains(&format!("{}/book", module)), "{}", main);
    assert!(!fs::read_to_string(shadow.join("pom.xml"))
        .unwrap()
        .contains("privxledger"));
}

#[test]
fn untrusted_shadow_cannot_declare_a_global_exception() {
    let t = TempDir::new().unwrap();
    write_text(t.path(),"pom.xml","<project><dependencies><dependency><groupId>com.alibaba.nacos</groupId><artifactId>nacos-client</artifactId></dependency></dependencies></project>");
    write_text(t.path(), "App.java", "class App { int nacos; }\n");
    let ok = run_cosveil(&["audit", ".", "--json"], Some(t.path()));
    ok.assert_success("manifest-backed well-known OSS");
    write_text(t.path(),"pom.xml","<project><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>privxmarker</artifactId></dependency></dependencies></project>");
    write_text(t.path(), "App.java", "class App { int privxmarker; }\n");
    let bad = run_cosveil(&["audit", ".", "--json"], Some(t.path()));
    assert_eq!(bad.code, 2);
    let r: Value = serde_json::from_str(&bad.stdout).unwrap();
    assert!(r["unknown_vocabulary"]
        .as_array()
        .unwrap()
        .contains(&json!("privxmarker")));
}

#[test]
fn bridge_refuses_linked_config_without_writing_outside_repo() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let other = t.path().join("external");
    write_text(&repo, "Unit.java", "class Unit { int zhifu; }\n");
    run(&repo, &["init", "--json"]);
    fs::create_dir(&other).unwrap();
    let conf = repo.join(".cosveil").join("config.toml");
    let dest = other.join("saved.toml");
    fs::rename(&conf, &dest).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&dest, &conf).unwrap();
    // A directory junction at the config-file slot must be refused BEFORE checking file type.
    #[cfg(windows)]
    assert!(Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&conf)
        .arg(&other)
        .output()
        .unwrap()
        .status
        .success());
    let before = fs::read(&dest).unwrap();
    let o = stdin_apply(&repo, &decision("zhifu", "protect").to_string(), false);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("reparse"));
    assert_eq!(before, fs::read(&dest).unwrap());
    #[cfg(windows)]
    fs::remove_dir(&conf).unwrap();
}

#[test]
fn prompt_file_is_create_only_and_works_before_init() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let out = t.path().join("terms.json");
    write_text(
        &repo,
        "Foo.java",
        r#"class Foo { String password = "DingdanCanary88"; int dingdanCanary; }"#,
    );
    let p = run_cosveil(
        &[
            "classify",
            "--export-prompt",
            "--out",
            out.to_str().unwrap(),
        ],
        Some(&repo),
    );
    p.assert_success("prompt");
    assert!(p.stdout.is_empty());
    let b = fs::read_to_string(&out).unwrap().to_lowercase();
    assert!(!b.contains("canary"));
    assert!(!b.contains("dingdan"));
    assert!(!repo.join(".cosveil").exists());
    let rerun = run_cosveil(
        &[
            "classify",
            "--export-prompt",
            "--out",
            out.to_str().unwrap(),
        ],
        Some(&repo),
    );
    assert_ne!(rerun.code, 0);
    assert_eq!(b, fs::read_to_string(out).unwrap().to_lowercase());
}

#[test]
fn forced_project_stem_preserves_sql_syntax_not_quoted_identifiers() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    write_text(
        &repo,
        "pom.xml",
        "<project><groupId>com.example</groupId><artifactId>order-service</artifactId></project>",
    );
    let query = "SELECT id FROM items ORDER BY id;";
    write_text(&repo,"query.sql",&format!("CREATE TABLE items (id INTEGER);\nINSERT INTO items VALUES (2), (1);\n{}\nCREATE TABLE \"order\" (id INTEGER);\n",query));
    write_text(
        &repo,
        "map.xml",
        &format!("<mapper><select id=\"list\">{}</select></mapper>", query),
    );
    write_text(
        &repo,
        "App.java",
        &format!("class App {{ String query = \"{}\"; }}", query),
    );
    run(&repo, &["init", "--json"]);
    run(
        &repo,
        &[
            "export",
            "--out",
            shadow.to_str().unwrap(),
            "--level",
            "l2",
            "--json",
        ],
    );
    let sql = fs::read_to_string(shadow.join("query.sql")).unwrap();
    assert!(sql.contains(query), "{}", sql);
    assert!(sql.contains("CREATE TABLE items (id INTEGER)"));
    assert!(!sql.contains("\"order\""), "{}", sql);
    assert!(fs::read_to_string(shadow.join("map.xml"))
        .unwrap()
        .contains(query));
    assert!(fs::read_to_string(shadow.join("App.java"))
        .unwrap()
        .contains(query));
    assert!(!fs::read_to_string(shadow.join("pom.xml"))
        .unwrap()
        .contains("order-service"));
}

/// Execute the actual exported files, not a guessed transformation. SQLite is
/// provided by Python's standard library for tests only (never linked into CoSVeil).
fn execute_exported_sql(stem: &str, schema: &str, query: &str) -> (String, String, Value) {
    let temp = TempDir::new().unwrap();
    let repo = temp.path().join("repo");
    let shadow = temp.path().join("shadow");
    write_text(
        &repo,
        "pom.xml",
        &format!(
            "<project><artifactId>{}-service</artifactId></project>",
            stem
        ),
    );
    write_text(&repo, "schema.sql", schema);
    write_text(&repo, "query.sql", query);
    run(&repo, &["init", "--json"]);
    run(
        &repo,
        &[
            "export",
            "--level",
            "l2",
            "--out",
            shadow.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!fs::read_to_string(shadow.join("pom.xml"))
        .unwrap()
        .contains(&format!("{}-service", stem)));
    let script = r#"import json, sqlite3
from pathlib import Path
db = sqlite3.connect(":memory:")
db.execute("PRAGMA foreign_keys=ON")
db.executescript(Path("schema.sql").read_text(encoding="utf-8"))
print(json.dumps(db.execute(Path("query.sql").read_text(encoding="utf-8")).fetchall()))"#;
    let python = if cfg!(windows) { "python" } else { "python3" };
    let output = Command::new(python)
        .args(["-I", "-c", script])
        .current_dir(&shadow)
        .output()
        .expect("SQL execution tests require Python 3 with sqlite3");
    let schema = fs::read_to_string(shadow.join("schema.sql")).unwrap();
    let query = fs::read_to_string(shadow.join("query.sql")).unwrap();
    assert!(
        output.status.success(),
        "{}\n{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        schema,
        query
    );
    (
        schema,
        query,
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

#[test]
fn sqlite_foreign_key_action_is_grammar_not_a_project_name() {
    let (schema, _, rows) = execute_exported_sql(
        "action",
        r#"
CREATE TABLE parent(id INTEGER PRIMARY KEY);
CREATE TABLE "action"(id INTEGER REFERENCES parent(id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED);
INSERT INTO parent VALUES (7);
INSERT INTO action VALUES (7);
CREATE TABLE no(id INTEGER);
INSERT INTO no SELECT id FROM action;"#,
        "SELECT action.id FROM no action;",
    );
    assert!(schema.contains("ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED"));
    assert!(!schema.contains("\"action\""));
    assert_eq!(rows, json!([[7]]));
}

#[test]
fn sqlite_quoted_and_bare_rank_are_one_table_but_rank_over_is_a_function() {
    let (schema, query, rows) = execute_exported_sql(
        "rank",
        r#"
CREATE TABLE "rank"(id INTEGER);
INSERT INTO rank VALUES (7), (3);
INSERT INTO [rank](id) VALUES (5);
SELECT id FROM rank;"#,
        "SELECT rank.id, RANK() OVER (ORDER BY rank.id) FROM rank ORDER BY id;",
    );
    assert!(!schema.contains("\"rank\""));
    assert!(query.contains("RANK() OVER"));
    assert!(!query.contains("FROM rank"));
    assert_eq!(rows, json!([[3, 1], [5, 2], [7, 3]]));
}

#[test]
fn standalone_mysql_hash_binding_lookalike_never_reaches_prompt() {
    let tmp = TempDir::new().unwrap();
    write_text(tmp.path(), "query.sql", "#{note} FROM privxcomment\n");
    let bundle = run(tmp.path(), &["classify", "--export-prompt"]);
    assert!(
        bundle["candidates"].as_array().unwrap().is_empty(),
        "{}",
        bundle
    );
    assert!(!bundle.to_string().contains("privxcomment"));
}

#[test]
fn inherited_group_is_private_and_same_go_owner_is_mapped_and_audited() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    write_text(&repo,"pom.xml","<project><parent><artifactId>privxparent</artifactId><groupId>com.zelvori</groupId></parent><artifactId>app</artifactId></project>");
    write_text(&repo,"sub/pom.xml","<project><parent><groupId>com.silvori</groupId><artifactId>privxparent</artifactId></parent><groupId>com.other</groupId><artifactId>service</artifactId></project>");
    write_text(
        &repo,
        "go.mod",
        "module github.com/felvori/app\n\ngo 1.18\nrequire github.com/felvori/privxtools v1.2.0\n",
    );
    write_text(
        &repo,
        "main.go",
        "package main\nimport _ \"github.com/felvori/privxtools\"\nfunc main(){}\n",
    );
    let r = run(&repo, &["init", "--json"]);
    let deps = r["auto_protected_dependencies"].as_array().unwrap();
    for term in ["felvori", "zelvori", "silvori", "privxparent", "privxtools"] {
        assert!(!deps.contains(&json!(term)), "{}", term);
    }
    let f = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["term"] == "zelvori")
        .unwrap();
    assert_eq!(f["category"], "OrgOrProject");
    assert!(f["signals"].to_string().contains("inherited"));
    run(
        &repo,
        &["export", "--out", shadow.to_str().unwrap(), "--json"],
    );
    let gomod = fs::read_to_string(shadow.join("go.mod")).unwrap();
    for s in [&gomod, &fs::read_to_string(shadow.join("main.go")).unwrap()] {
        assert!(!s.contains("felvori"), "{}", s);
        assert!(!s.contains("privxtools"), "{}", s);
    }
    assert!(!fs::read_to_string(shadow.join("pom.xml"))
        .unwrap()
        .contains("zelvori"));
    let leaked = format!("{}\nrequire github.com/felvori/privxtools v1.3.0\n", gomod);
    write_text(&shadow, "go.mod", &leaked);
    let result = run_cosveil(
        &[
            "audit",
            shadow.to_str().unwrap(),
            "--vault",
            ".cosveil/vault.json",
            "--json",
        ],
        Some(&repo),
    );
    assert_eq!(result.code, 2, "{}", result.combined());
    assert!(
        result.stdout.contains("privxtools") || result.stdout.contains("felvori"),
        "{}",
        result.stdout
    );
    let bare = t.path().join("standalone");
    write_text(
        &bare,
        "go.mod",
        "module github.com/felvori/app\nrequire github.com/felvori/privxtools v1.2.0\n",
    );
    let standalone = run_cosveil(&["audit", ".", "--json"], Some(&bare));
    assert_eq!(standalone.code, 2);
    let obj: Value = serde_json::from_str(&standalone.stdout).unwrap();
    assert!(
        obj["unknown_vocabulary"]
            .as_array()
            .unwrap()
            .contains(&json!("privxtools")),
        "{}",
        obj
    );
}

#[test]
fn prompt_denies_runtime_credential_spellings_and_mysql_comment_only_terms() {
    // Use a fresh worktree within Cargo's scratch directory. Even when that
    // directory is ignored by an enclosing repo, the candidate must be visible
    // both before and after CoSVeil init.
    let t = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let p = t.path();
    run_git(p, &["init", "--quiet", "--template="]);
    write_text(
        p,
        "App.java",
        r#"class App { int zelvori, tolvari, merovan; String password = "to\154vari"; }"#,
    );
    write_text(p, "config.json", r#"{"password":"ze\u006cvori"}"#);
    write_text(
        p,
        "secret.java",
        r#"class Secret { String password = "me\uuuu0072ovan"; }"#,
    );
    write_text(
        p,
        "query.sql",
        "# FROM privxcomment\nSELECT id FROM claim; # JOIN anotherprivx\n",
    );
    let check = || {
        let r = run(p, &["classify", "--export-prompt"]);
        let candidates = r["candidates"].as_array().unwrap();
        assert!(candidates.iter().any(|f| f["term"] == "claim"));
        for bad in [
            "zelvori",
            "tolvari",
            "merovan",
            "privxcomment",
            "anotherprivx",
        ] {
            assert!(!r.to_string().contains(bad), "unexpected {}: {}", bad, r);
        }
    };
    check();
    run(p, &["init", "--json"]);
    fs::remove_file(p.join("config.json")).unwrap();
    fs::remove_file(p.join("secret.java")).unwrap();
    write_text(
        p,
        "App.java",
        "class App { int zelvori, tolvari, merovan; }",
    );
    check();
}
