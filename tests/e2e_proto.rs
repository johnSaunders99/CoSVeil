mod common;
use common::*;
use cosveil::{Config, LanguageKind};
use std::{fs, path::Path};
use tempfile::TempDir;

const TYPES: &str = r#"syntax = "proto3";
package hub.payroll;
option java_package = "demo.payroll";
option java_multiple_files = true;
option java_outer_classname = "PayrollContracts";
option go_package = "example.com/payroll/api;payroll";
import 'google/protobuf/timestamp.proto';
import "google/api/annotations.proto";
import "validate/validate.proto";
/* 薪資資料
   不對外公開 */
message PayrollEntry {
  string payroll_code = 1;
  google.protobuf.Timestamp created_at = 2;
  oneof payroll_choice { int64 payroll_total = 3; }
}
enum PayrollState { PAYROLL_STATE_UNSPECIFIED = 0; }
"#;
const API: &str = r#"syntax = "proto3";
package hub.payroll;
option java_package = "demo.payroll";
option go_package = "example.com/payroll/api;payroll";
import public "model/payroll.proto";
// 客戶資料
service PayrollService {
  rpc LoadPayroll (stream PayrollEntry) returns (PayrollEntry);
}
"#;
const JAVA: &str = "package client;\nimport demo.payroll.PayrollEntry;\nimport demo.payroll.PayrollServiceGrpc;\nclass Handler extends PayrollServiceGrpc.PayrollServiceImplBase {\n  @Override public void loadPayroll(PayrollEntry request) {}\n  String read(PayrollEntry entry) { return entry.getPayrollCode(); }\n}\n";
const GO: &str = "package client\nimport pb \"example.com/payroll/api\"\nfunc Read(entry *pb.PayrollEntry) string { return entry.PayrollCode }\nfunc Fetch(c pb.PayrollServiceClient, req *pb.PayrollEntry) { c.LoadPayroll(nil, req); _ = pb.PayrollState_PAYROLL_STATE_UNSPECIFIED }\n";
const PY: &str = "from model.payroll_pb2 import PayrollEntry\nimport model.payroll_pb2 as pb\nfrom api_pb2_grpc import PayrollServiceStub\n\ndef fetch(client: PayrollServiceStub, entry: PayrollEntry):\n    client.LoadPayroll(entry)\n    return pb.PAYROLL_STATE_UNSPECIFIED\n\ndef load(entry: PayrollEntry):\n    return pb.PayrollEntry(payroll_code=entry.payroll_code)\n";

fn setup() -> (TempDir, std::path::PathBuf) {
    let t = TempDir::new().unwrap();
    let r = t.path().join("repo");
    write_text(&r, "schemas/api.proto", API);
    write_text(&r, "schemas/model/payroll.proto", TYPES);
    write_text(&r, "unused/other.proto", "syntax = \"proto3\";\n");
    write_text(&r, "client/Handler.java", JAVA);
    write_text(&r, "client/read.go", GO);
    write_text(&r, "client/read.py", PY);
    run_cosveil(&["init", r.to_str().unwrap()], None).assert_success("init proto");
    let mut c = Config::load(&r).unwrap();
    c.stem_glossary.insert("payroll".into(), "velrik".into());
    c.save(&r).unwrap();
    (t, r)
}

#[test]
fn java_generated_collection_and_oneof_accessors_typecheck_at_l3() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    let generated = t.path().join("generated");
    let classes = t.path().join("classes");
    fs::create_dir(&generated).unwrap();
    fs::create_dir(&classes).unwrap();
    write_text(
        &repo,
        "contract.proto",
        r#"syntax = "proto3";
package api;
option java_multiple_files = true;
message Detail { repeated string payroll_code = 1; }
message Entry {
  repeated string payroll_code = 1;
  map<string, int32> payroll_totals = 2;
  oneof payroll_choice { string payroll_name = 3; int32 payroll_id = 4; }
  repeated Entry payroll_details = 5;
  map<string, Entry> payroll_index = 6;
  oneof payroll2nd_choice { string payrollCode2x = 7; }
}
"#,
    );
    write_text(
        &repo,
        "Client.java",
        r#"import api.Entry;
import api.EntryOrBuilder;
import java.util.List;
import static api.Entry.Payroll2NdChoiceCase.PAYROLLCODE2X;
public class Client {
  public int use(Entry e, EntryOrBuilder view, Foreign other) {
    Entry.Builder b = e.toBuilder();
    b.clearPayrollCode().addPayrollCode("x").addAllPayrollCode(e.getPayrollCodeList())
        .setPayrollCode(0, e.getPayrollCode(0)).addPayrollCodeBytes(e.getPayrollCodeBytes(0));
    b.putPayrollTotals("x", 1).putAllPayrollTotals(e.getPayrollTotalsMap()).removePayrollTotals("x");
    b.clearPayrollChoice().setPayrollName("name");
    boolean named = e.getPayrollChoiceCase() == Entry.PayrollChoiceCase.PAYROLL_NAME;
    boolean empty = view.getPayrollChoiceCase() == Entry.PayrollChoiceCase.PAYROLLCHOICE_NOT_SET;
    int count = e.getPayrollDetailsList().get(0).getPayrollCodeCount()
        + view.getPayrollDetailsOrBuilderList().get(0).getPayrollCodeCount()
        + e.getPayrollIndexMap().get("child").getPayrollCodeCount();
    b.getPayrollDetailsBuilderList().get(0).clearPayrollCode();
    for (Entry child : e.getPayrollDetailsList()) count += child.getPayrollCodeCount();
    List<? extends EntryOrBuilder> children = e.getPayrollDetailsOrBuilderList();
    count += children.get(0).getPayrollCodeCount();
    if (e.getPayroll2NdChoiceCase() == PAYROLLCODE2X) count++;
    switch (e.getPayrollChoiceCase()) {
      case PAYROLL_NAME: count++; break;
      case PAYROLLCHOICE_NOT_SET: count--; break;
      default: break;
    }
    e.getPayrollDetailsOrBuilder(0).getPayrollCodeList();
    b.addPayrollDetailsBuilder().addPayrollCode("child");
    return (named || empty ? count : 0) + e.getPayrollCodeCount() + view.getPayrollCodeCount() + other.getPayrollCodeCount()
        + (e.hasPayrollName() && e.containsPayrollTotals("x") ? e.getPayrollTotalsOrThrow("x")
        : e.getPayrollTotalsOrDefault("x", 2));
  }
}
"#,
    );
    write_text(
        &repo,
        "WildcardClient.java",
        r#"import api.*;
import java.util.*;
class WildcardClient {
  int count(Detail item) {
    List<Detail> children = Collections.singletonList(item);
    Map<String, Detail> indexed = Collections.singletonMap("child", item);
    return children.get(0).getPayrollCodeCount() + indexed.get("child").getPayrollCodeCount();
  }
  static class Custom {
    interface List<T> { Foreign get(int index); }
    int count(List<Detail> children) { return children.get(0).getPayrollCodeCount(); }
  }
}
"#,
    );
    let r = repo.to_str().unwrap();
    run_cosveil(&["init", r], None).assert_success("init generated ABI");
    let mut cfg = Config::load(&repo).unwrap();
    cfg.stem_glossary.insert("payroll".into(), "velrik".into());
    cfg.save(&repo).unwrap();
    run_cosveil(
        &[
            "export",
            r,
            "--out",
            shadow.to_str().unwrap(),
            "--level",
            "l3",
        ],
        None,
    )
    .assert_success("export accessor ABI");
    let schema = shadow_path_for(&repo, &shadow, "contract.proto");
    let contract = read_text(&shadow, &schema);
    for name in [
        "repeated string velrik_code",
        "map<string, int32> velrik_totals",
        "oneof velrik_choice",
        "repeated Entry velrik_details",
    ] {
        assert!(contract.contains(name), "{}", contract);
    }
    let client = shadow.join(shadow_path_for(&repo, &shadow, "Client.java"));
    let wildcard_client = shadow.join(shadow_path_for(&repo, &shadow, "WildcardClient.java"));
    // A different receiver has the *same* method name. Only the generated calls move.
    write_text(
        &generated,
        "Foreign.java",
        "public interface Foreign { int getPayrollCodeCount(); }",
    );
    let mut javac = std::process::Command::new("javac");
    match (
        std::env::var_os("COSVEIL_TEST_PROTOC"),
        std::env::var_os("COSVEIL_TEST_PROTOBUF_JAR"),
    ) {
        (Some(protoc), Some(jar)) => {
            let out = std::process::Command::new(protoc)
                .current_dir(&shadow)
                .arg("--proto_path=.")
                .arg(format!("--java_out={}", generated.display()))
                .arg(schema)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            javac.arg("-cp").arg(jar);
        }
        (None, None) => {
            // Offline signature oracle: independent of both the mapper and the
            // transformed client. The release check also compiles real protoc output.
            write_text(
                &generated,
                "api/Detail.java",
                "package api; public interface Detail { int getVelrikCodeCount(); }",
            );
            write_text(
                &generated,
                "api/EntryOrBuilder.java",
                r#"package api;
public interface EntryOrBuilder {
  int getVelrikCodeCount(); String getVelrikCode(int i); Object getVelrikCodeBytes(int i);
  java.util.List<String> getVelrikCodeList(); java.util.Map<String,Integer> getVelrikTotalsMap();
  EntryOrBuilder getVelrikDetailsOrBuilder(int i); Entry.VelrikChoiceCase getVelrikChoiceCase();
  Entry.Payroll2NdChoiceCase getPayroll2NdChoiceCase();
  java.util.List<Entry> getVelrikDetailsList(); java.util.List<? extends EntryOrBuilder> getVelrikDetailsOrBuilderList();
  java.util.Map<String,Entry> getVelrikIndexMap();
  boolean hasVelrikName(); boolean containsVelrikTotals(String k);
  int getVelrikTotalsOrThrow(String k); int getVelrikTotalsOrDefault(String k, int n);
}"#,
            );
            write_text(
                &generated,
                "api/Entry.java",
                r#"package api;
public abstract class Entry implements EntryOrBuilder {
  public enum VelrikChoiceCase { VELRIK_NAME, VELRIK_ID, VELRIKCHOICE_NOT_SET }
  public enum Payroll2NdChoiceCase { VELRIKCODE2X, PAYROLL2NDCHOICE_NOT_SET }
  public abstract Builder toBuilder();
  public static abstract class Builder implements EntryOrBuilder {
    public abstract Builder clearVelrikCode(); public abstract Builder addVelrikCode(String s);
    public abstract Builder addAllVelrikCode(Iterable<String> s);
    public abstract Builder setVelrikCode(int i, String s); public abstract Builder addVelrikCodeBytes(Object b);
    public abstract Builder putVelrikTotals(String k, int v); public abstract Builder removeVelrikTotals(String k);
    public abstract Builder putAllVelrikTotals(java.util.Map<String,Integer> m);
    public abstract Builder clearVelrikChoice(); public abstract Builder setVelrikName(String s);
    public abstract Builder addVelrikDetailsBuilder();
    public abstract java.util.List<Builder> getVelrikDetailsBuilderList();
  }
}"#,
            );
        }
        _ => panic!("set both COSVEIL_TEST_PROTOC and COSVEIL_TEST_PROTOBUF_JAR, or neither"),
    }
    let api = fs::read_dir(generated.join("api")).unwrap();
    let out = javac
        .arg("-proc:none")
        .arg("-d")
        .arg(classes)
        .arg(&client)
        .arg(&wildcard_client)
        .arg(generated.join("Foreign.java"))
        .args(api.map(|f| f.unwrap().path()))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{}\n{}",
        fs::read_to_string(&client).unwrap(),
        fs::read_to_string(&wildcard_client).unwrap(),
        String::from_utf8_lossy(&out.stderr)
    );
    // Introduce an additional qualified comparison that wasn't present in
    // the baseline. The NOT_SET constant has no stem boundary after VELRIK.
    let old = fs::read_to_string(&client).unwrap();
    let added =
        "Entry.VelrikChoiceCase.VELRIK_NAME != Entry.VelrikChoiceCase.VELRIKCHOICE_NOT_SET && ";
    let anchor = old.find("== Entry.VelrikChoiceCase.VELRIK_NAME").unwrap();
    let start = old[..anchor].rfind(" = ").unwrap() + 3;
    let mut edited = old;
    edited.insert_str(start, added);
    fs::write(&client, edited).unwrap();
    let before = read_text(&repo, "Client.java");
    run_cosveil(
        &["restore", r, "--from", shadow.to_str().unwrap(), "--apply"],
        None,
    )
    .assert_success("restore generated oneof enum constants");
    assert_eq!(read_text(&repo, "Client.java"), before.replace("boolean named = ", "boolean named = Entry.PayrollChoiceCase.PAYROLL_NAME != Entry.PayrollChoiceCase.PAYROLLCHOICE_NOT_SET && "));
}

#[test]
fn generated_contracts_share_stems_without_generated_sources() {
    let (t, repo) = setup();
    let r = repo.to_str().unwrap();
    assert_eq!(
        LanguageKind::from_path(Path::new("x.proto")),
        LanguageKind::Proto
    );
    for level in ["l2", "l3"] {
        let shadow = t.path().join(level);
        let s = shadow.to_str().unwrap();
        run_cosveil(&["export", r, "--out", s, "--level", level], None)
            .assert_success("polyglot export");
        let read = |p: &str| read_text(&shadow, &shadow_path_for(&repo, &shadow, p));
        let schema_path = shadow_path_for(&repo, &shadow, "schemas/model/payroll.proto");
        assert!(
            schema_path.ends_with("/model/velrik.proto"),
            "{}",
            schema_path
        );
        let types = read("schemas/model/payroll.proto");
        for needle in [
            "package hub.velrik;",
            "option java_package = \"demo.velrik\";",
            "option java_multiple_files = true;",
            "java_outer_classname = \"VelrikContracts\"",
            "example.com/velrik/api;velrik",
            "'google/protobuf/timestamp.proto'",
            "\"google/api/annotations.proto\"",
            "\"validate/validate.proto\"",
            "message VelrikEntry",
            "oneof velrik_choice",
            "string velrik_code = 1;",
            "google.protobuf.Timestamp",
            "enum VelrikState",
            "VELRIK_STATE_UNSPECIFIED = 0",
        ] {
            assert!(
                types.contains(needle),
                "{} missing {}\n{}",
                level,
                needle,
                types
            );
        }
        assert!(!types.contains("薪資"));
        let api = read("schemas/api.proto");
        assert!(
            api.contains("import public \"model/velrik.proto\";")
                && api.contains("rpc LoadVelrik (stream VelrikEntry)")
                && api.contains("service VelrikService"),
            "{}",
            api
        );
        for (file, needles) in [
            (
                "client/Handler.java",
                vec![
                    "demo.velrik.VelrikEntry",
                    "getVelrikCode()",
                    "VelrikServiceGrpc.VelrikServiceImplBase",
                    "void loadVelrik(",
                ],
            ),
            (
                "client/read.go",
                vec![
                    "example.com/velrik/api",
                    "pb.VelrikEntry",
                    ".VelrikCode",
                    "pb.VelrikServiceClient",
                    ".LoadVelrik(",
                    "pb.VelrikState_VELRIK_STATE_UNSPECIFIED",
                ],
            ),
            (
                "client/read.py",
                vec![
                    "from model.velrik_pb2 import VelrikEntry",
                    "import model.velrik_pb2 as pb",
                    "pb.VelrikEntry(velrik_code=",
                    ".velrik_code)",
                    "import VelrikServiceStub",
                    ".LoadVelrik(",
                    "pb.VELRIK_STATE_UNSPECIFIED",
                ],
            ),
        ] {
            let src = read(file);
            for needle in needles {
                assert!(
                    src.contains(needle),
                    "{} {} missing {}\n{}",
                    level,
                    file,
                    needle,
                    src
                );
            }
        }
        run_cosveil(
            &["audit", s, "--vault", &format!("{}/.cosveil/vault.json", r)],
            None,
        )
        .assert_success("audit four languages");
        if level == "l3" {
            write_text(
                &shadow,
                &schema_path,
                &types.replace("velrik_code = 1;", "velrik_code = 4;"),
            );
            run_cosveil(&["restore", r, "--from", s, "--apply"], None)
                .assert_success("restore contract");
            assert_eq!(
                read_text(&repo, "schemas/model/payroll.proto"),
                TYPES.replace("payroll_code = 1;", "payroll_code = 4;")
            );
        }
    }
}
#[test]
fn proto_slice_follows_only_real_local_imports_and_scans_leaks() {
    let (t, repo) = setup();
    let r = repo.to_str().unwrap();
    let mut cfg = Config::load(&repo).unwrap();
    cfg.force_anonymize_stems.insert("capacity".into());
    cfg.save(&repo).unwrap();
    // Neither text that looks like imports inside comments nor protected Google imports are edges.
    write_text(
        &repo,
        "schemas/api.proto",
        &format!("{}// import \"other.proto\";\n", API),
    );
    write_text(
        &repo,
        "schemas/google/api/annotations.proto",
        "message NeverSelected {}\n",
    );
    for mode in ["skeleton", "full"] {
        let shadow = t.path().join(mode);
        let s = shadow.to_str().unwrap();
        run_cosveil(
            &[
                "export",
                r,
                "--out",
                s,
                "--level",
                "l2",
                "--only",
                "schemas/api.proto",
                "--deps",
                mode,
            ],
            None,
        )
        .assert_success("slice");
        let store = load_shadow_state(&repo);
        let state = store.find_for_shadow(&shadow).unwrap();
        assert_eq!(state.files_by_original.len(), 2);
        let rec = &state.files_by_original["schemas/model/payroll.proto"];
        assert_eq!(rec.is_skeleton, mode == "skeleton");
        let src = read_text(&shadow, &rec.shadow_path);
        assert!(src.contains("message VelrikEntry") && src.contains("google.protobuf.Timestamp"));
        if mode == "skeleton" {
            assert!(!src.contains("/*") && !src.contains("[comment]"));
        }
        run_cosveil(&["audit", s], None).assert_success("slice audit");
    }
    let probe = t.path().join("vault-audit");
    write_text(
        &probe,
        "contract.proto",
        "message Data { int32 capacity = 3; }\n",
    );
    run_cosveil(&["audit", probe.to_str().unwrap()], None)
        .assert_success("ordinary English without private vocabulary");
    let known = run_cosveil(
        &[
            "audit",
            probe.to_str().unwrap(),
            "--vault",
            repo.join(".cosveil/vault.json").to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(known.code, 2, "{}", known.combined());
    assert!(known.stdout.contains("capacity"));
    let leaks = t.path().join("leaks");
    fs::create_dir(&leaks).unwrap();
    write_text(
        &leaks,
        "api.proto",
        "syntax = \"proto3\";\nmessage Zorblax { string zorblax_code = 1; }\n// 私有 10.34.8.9\n",
    );
    let audit = run_cosveil(&["audit", leaks.to_str().unwrap(), "--json"], None);
    assert_eq!(audit.code, 2, "{}", audit.combined());
    for category in ["internal_ip", "non_ascii_text", "unknown_vocabulary"] {
        assert!(audit.stdout.contains(category), "{}", audit.stdout);
    }
}

#[test]
fn namespaces_and_numeric_tags_are_not_credentials_but_same_host_in_data_is() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    let (r, s) = (repo.to_str().unwrap(), shadow.to_str().unwrap());
    write_text(&repo,"contract.proto","syntax = \"proto3\";\npackage payroll.internal;\noption java_package = \"payroll.internal\";\nmessage Payroll { string password = 1; string key = 2; }\n// reach payroll.internal at 10.34.8.9\n");
    write_text(
        &repo,
        "payroll/internal/Payroll.java",
        "package payroll.internal;\npublic class Payroll {}\n",
    );
    run_cosveil(&["init", r], None).assert_success("init");
    run_cosveil(&["export", r, "--out", s, "--level", "l2"], None).assert_success("export");
    let alias = require_stem(&load_vault(&repo), "payroll");
    let src = read_text(&shadow, &shadow_path_for(&repo, &shadow, "contract.proto"));
    let package = format!("{}.internal", alias);
    assert!(
        src.contains(&format!("package {};", package))
            && src.contains(&format!("java_package = \"{}\"", package)),
        "{}",
        src
    );
    assert!(
        src.contains("string password = 1; string key = 2;")
            && !src.contains("10.34.8.9")
            && !src.contains("reach payroll.internal"),
        "{}",
        src
    );
    let java = read_text(
        &shadow,
        &shadow_path_for(&repo, &shadow, "payroll/internal/Payroll.java"),
    );
    assert!(java.contains(&format!("package {};", package)), "{}", java);
    run_cosveil(&["audit", s], None).assert_success("namespaces are not leaked hosts");
}
