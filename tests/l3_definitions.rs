mod common;

use common::{load_vault, read_text, run_cosveil, shadow_path_for, write_text};
use cosveil::Vault;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use walkdir::WalkDir;

fn export(root: &Path, shadow: &Path) {
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.to_str().unwrap(),
            "--level",
            "l3",
        ],
        None,
    )
    .assert_success("L3 export");
}
fn audit(shadow: &Path) {
    run_cosveil(&["audit", shadow.to_str().unwrap()], None)
        .assert_success("standalone shadow audit");
}
fn restore(root: &Path, shadow: &Path) {
    run_cosveil(
        &[
            "restore",
            root.to_str().unwrap(),
            "--from",
            shadow.to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("apply edited shadow");
}
fn fake<'a>(vault: &'a Vault, prefix: &str, real: &str) -> &'a str {
    let f = vault
        .l3_definitions
        .get(prefix)
        .and_then(|names| names.get_forward(real))
        .unwrap_or_else(|| panic!("no {} definition for {}", prefix, real));
    assert_eq!(f.len(), prefix.len() + 6);
    assert!(f.starts_with(prefix) && f[prefix.len()..].bytes().all(|c| c.is_ascii_digit()));
    f
}
fn compile(cmd: &mut Command) {
    let out = cmd.output().expect("compiler required for L3 acceptance");
    assert!(
        out.status.success(),
        "{:?}\n{}\n{}",
        cmd,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
fn go(root: &Path) {
    compile(
        Command::new("go")
            .args(["build", "./..."])
            .current_dir(root)
            .env("GOPROXY", "off")
            .env("GOSUMDB", "off")
            .env("GOWORK", "off")
            .env("GOFLAGS", "")
            .env("GOTOOLCHAIN", "local"),
    );
}
fn javac(root: &Path) {
    let classes = TempDir::new().unwrap(); // classfiles are not part of the shadow or AI edit.
    let mut cmd = Command::new("javac");
    cmd.current_dir(root)
        .args(["-proc:none", "-encoding", "UTF-8", "-classpath"])
        .arg(classes.path())
        .arg("-d")
        .arg(classes.path());
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !e.file_name().to_string_lossy().starts_with('.'))
    {
        let e = entry.unwrap();
        if e.path().extension().and_then(|e| e.to_str()) == Some("java") {
            cmd.arg(e.path());
        }
    }
    compile(&mut cmd);
}

#[test]
fn review_java_inherited_contract_and_implicit_java_lang_names_compile() {
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(
        r,
        "base/Base.java",
        "package base; public class Base { public int applyAsInt(int n) { return n; } }\n",
    );
    write_text(
        r,
        "base/Middle.java",
        "package base; public class Middle extends Base {}\n",
    );
    write_text(r, "app/Job.java", "package app;\n@Deprecated @SuppressWarnings(\"unused\")\npublic class Job extends base.Middle implements java.util.function.IntUnaryOperator {\n @Override public String toString() { return String.valueOf((Object)this.getClass()); }\n}\n");
    write_text(
        r,
        "app/Action.java",
        "package app; @FunctionalInterface public interface Action { int run(int n); }\n",
    );
    write_text(r, "app/Tools.java", "package app; class Tools { @SafeVarargs static <T> int size(T... args) { return args.length; } }\n");
    write_text(r, "local/Names.java", "package local; class Deprecated {} class Override {} class SuppressWarnings {} class FunctionalInterface {} class SafeVarargs {} class String {} class Object {}\n");
    javac(r);
    export(r, s);
    let job = read_text(s, &shadow_path_for(r, s, "app/Job.java"));
    assert!(
        job.contains("@Deprecated")
            && job.contains("@SuppressWarnings")
            && job.contains("@Override"),
        "{}",
        job
    );
    assert!(read_text(s, &shadow_path_for(r, s, "base/Base.java")).contains("applyAsInt"));
    javac(s);
}

#[test]
fn review_go_embedded_method_sets_satisfy_external_interface() {
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(r, "go.mod", "module example.com/store\n\ngo 1.17\n");
    write_text(r,"model/base.go","package model\nimport \"io\"\ntype Base struct{}\nfunc (Base) WriteTo(w io.Writer) (int64,error) { return 0,nil }\n");
    write_text(r,"work/wrapper.go","package work\nimport (\"io\"; model \"example.com/store/model\")\ntype Alias = model.Base\ntype Wrapper struct { *Alias }\ntype Final struct { Wrapper }\nvar _ io.WriterTo = Final{}\n");
    go(r);
    export(r, s);
    assert!(read_text(s, &shadow_path_for(r, s, "model/base.go")).contains(" WriteTo("));
    go(s);
}

// Each boundary gets a fresh vault. A var assertion in one fixture must never
// mask a failure in a return, conversion, assignment, or literal in another.
fn go_boundary_case(body: &str) {
    go_boundary_with("", body);
}
fn go_boundary_with(declarations: &str, body: &str) {
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(r, "go.mod", "module example.test/stream\n\ngo 1.17\n");
    let types = r#"package stream
import "io"
type Contract interface { WriteTo(io.Writer) (int64, error) }
type Layer interface { Contract }
type Wrapper struct { Layer }
type Local struct{}
func (Local) SpareCount() int { return 1 }
type Box struct { Out io.WriterTo; Other Local }
"#;
    write_text(r, "types.go", &format!("{}{}\n", types, declarations));
    write_text(
        r,
        "use.go",
        &format!("package stream\nimport \"io\"\n{}\n", body),
    );
    go(r);
    export(r, s);
    let types = read_text(s, &shadow_path_for(r, s, "types.go"));
    assert!(
        types.contains(" WriteTo("),
        "lost contract for {}:\n{}",
        body,
        types
    );
    assert!(
        !types.contains(" SpareCount("),
        "unrelated method was needlessly retained:\n{}",
        types
    );
    go(s);
}

#[test]
fn signoff_go_interface_embedding_at_var_assertion() {
    go_boundary_case("var _ io.WriterTo = Wrapper{}\nfunc Discard() { _ = Local{} }");
}
#[test]
fn signoff_go_interface_embedding_at_typed_return() {
    go_boundary_case("func Stream() io.WriterTo { return Wrapper{} }");
}
#[test]
fn signoff_go_interface_embedding_at_typed_assignment() {
    go_boundary_case("func Store(out io.WriterTo) { out = Wrapper{}; _ = out }");
}
#[test]
fn signoff_go_interface_embedding_at_conversion() {
    go_boundary_case("func Convert() { _ = io.WriterTo(Wrapper{}) }");
}
#[test]
fn signoff_go_interface_embedding_in_composite_literals() {
    go_boundary_case("func Store() { _ = map[string][]io.WriterTo{\"out\": {Wrapper{}}} }");
}
#[test]
fn signoff_go_interface_embedding_in_named_struct_field() {
    go_boundary_case("var _ io.Reader\nfunc Store() { _ = Box{Out: Wrapper{}, Other: Local{}} }");
}
#[test]
fn signoff_go_interface_multi_result_keeps_only_assigned_method_set() {
    go_boundary_case("func Both() (Local, io.WriterTo) { return Local{}, Wrapper{} }");
}
#[test]
fn signoff_go_assignment_to_crossfile_inferred_interface() {
    go_boundary_with(
        "var saved = io.WriterTo(nil)",
        "var _ io.Reader\nfunc Store() { saved = &Wrapper{} }",
    );
}
#[test]
fn signoff_go_assignment_to_promoted_interface_field() {
    go_boundary_with(
        "type Holder struct { Box }",
        "var _ io.Reader\nfunc Store(h *Holder) { h.Out = Wrapper{} }",
    );
}
#[test]
fn signoff_go_assignment_into_named_interface_map() {
    go_boundary_with(
        "type Outputs map[string]io.WriterTo",
        "var _ io.Reader\nfunc Store(dst Outputs) { dst[\"out\"] = Wrapper{} }",
    );
}
#[test]
fn signoff_go_short_declaration_reuses_only_same_block_destinations() {
    go_boundary_with("func Empty() (io.WriterTo,bool) { return nil,false }",
        "func Store(out io.WriterTo) { { out := Local{}; _ = out }; out, fresh := Empty(); _ = fresh; out = Wrapper{}; _ = out }");
}
#[test]
fn signoff_go_alias_conversion_and_defined_interface_promotion() {
    go_boundary_with(
        "type Result = io.WriterTo\ntype Defined Layer\ntype Output struct { Defined }",
        "var _ io.Reader\nfunc Convert() { _ = Result(Output{}) }",
    );
}
#[test]
fn signoff_go_guides_each_result_of_a_forwarded_tuple() {
    go_boundary_with(
        "func Pair() (Local,Wrapper) { return Local{},Wrapper{} }",
        "func Stream() (Local,io.WriterTo) { return Pair() }",
    );
}
#[test]
fn signoff_go_external_parameter_of_a_promoted_method() {
    go_boundary_with(
        "type Base struct{}\nfunc (Base) Put(w io.WriterTo) {}\ntype Pump struct { Base }",
        "var _ io.Reader\nfunc Store() { Pump{}.Put(Wrapper{}) }",
    );
}
#[test]
fn signoff_go_interface_promotion_across_qualified_imports() {
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(r, "go.mod", "module example.test/parts\n\ngo 1.17\n");
    write_text(r,"api/write.go", "package api\nimport \"io\"\ntype Contract interface { WriteTo(io.Writer) (int64,error) }\n");
    write_text(r,"core/layer.go", "package core\nimport api \"example.test/parts/api\"\ntype Layer interface { api.Contract }\n");
    write_text(r,"stream/use.go", "package stream\nimport (\"io\"; c \"example.test/parts/core\")\ntype Wrapper struct { c.Layer }\nfunc Stream() io.WriterTo { return Wrapper{} }\n");
    go(r);
    export(r, s);
    assert!(read_text(s, &shadow_path_for(r, s, "api/write.go")).contains(" WriteTo("));
    go(s);
}

#[test]
fn review_mybatis_qualified_result_map_and_new_service_descriptor_roundtrip() {
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(
        r,
        "api/PricePort.java",
        "package api; public interface PricePort {}\n",
    );
    write_text(
        r,
        "p/ParentMapper.java",
        "package p; public interface ParentMapper {}\n",
    );
    write_text(
        r,
        "p/ChildMapper.java",
        "package p; public interface ChildMapper {}\n",
    );
    write_text(r,"db/parent.xml","<mapper namespace=\"p.ParentMapper\"><resultMap id=\"base\" type=\"api.PricePort\"/></mapper>\n");
    let child = "<mapper namespace=\"p.ChildMapper\"><resultMap id=\"child\" type=\"api.PricePort\" extends=\"p.ParentMapper.base\"/></mapper>\n";
    write_text(r, "db/child.xml", child);
    export(r, s);
    let vault = load_vault(r);
    let parent = fake(&vault, "CvType", "ParentMapper");
    let port = fake(&vault, "CvType", "PricePort");
    let parent_xml = read_text(s, &shadow_path_for(r, s, "db/parent.xml"));
    let namespace = parent_xml
        .split("namespace=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert!(namespace.ends_with(parent), "{}", parent_xml);
    let path = shadow_path_for(r, s, "db/child.xml");
    let xml = read_text(s, &path);
    assert!(
        xml.contains(&format!("extends=\"{}.base\"", namespace)),
        "{}",
        xml
    );
    write_text(s, &path, &xml.replace("id=\"child\"", "id=\"other\""));
    write_text(
        s,
        &format!("resources/META-INF/services/api.{}", port),
        &format!("api.{}\n", port),
    );
    restore(r, s);
    assert_eq!(
        read_text(r, "db/child.xml"),
        child.replace("id=\"child\"", "id=\"other\"")
    );
    assert_eq!(
        read_text(r, "resources/META-INF/services/api.PricePort"),
        "api.PricePort\n"
    );
}

#[test]
fn go_builds_across_packages_before_and_after_ai_edit() {
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(r, "go.mod", "module example.test/market\n\ngo 1.17\n");
    write_text(
        r,
        "model/engine.go",
        r#"package model
type ArbitrageEngine struct{}
type SpreadQuote struct { EdgeAmount int `json:"edge_amount" db:"edge_amount" yaml:"edge_amount"` }
type QuoteReader interface { ComputeOptimalSpread() SpreadQuote }
type spreadCount int
type QuoteAlias = SpreadQuote
type entry struct { zorbix int }
func wrap(zorbix int) entry { return entry{zorbix: zorbix} }
const DefaultLimit = 5
var lastCount spreadCount
func adjustSpread() int { return int(lastCount) + DefaultLimit }
func (ArbitrageEngine) ComputeOptimalSpread() SpreadQuote {
    return SpreadQuote{EdgeAmount: adjustSpread()}
}
"#,
    );
    write_text(
        r,
        "model/lookup.go",
        r#"package model
type SpreadError struct{}
func (SpreadError) Error() string { return "error" }
var _ error = SpreadError{}
func BuildSpreadQuote(reader QuoteReader) QuoteAlias { return reader.ComputeOptimalSpread() }
"#,
    );
    write_text(
        r,
        "main.go",
        r#"package main
import pricing "example.test/market/model"
func main() {
    engine := pricing.ArbitrageEngine{}
    quote := pricing.BuildSpreadQuote(engine)
    println(quote.EdgeAmount)
}
"#,
    );
    let before = read_text(r, "model/engine.go");
    export(r, s);
    let v = load_vault(r);
    let engine = fake(&v, "CvType", "ArbitrageEngine");
    let quote = fake(&v, "CvType", "SpreadQuote");
    let compute = fake(&v, "CvFn", "ComputeOptimalSpread");
    let field = fake(&v, "CvFld", "EdgeAmount");
    let limit = fake(&v, "CvVar", "DefaultLimit");
    let count = fake(&v, "cvVar", "lastCount");
    let adjust = fake(&v, "cvFn", "adjustSpread");
    let kind = fake(&v, "cvType", "spreadCount");
    let builder = fake(&v, "CvFn", "BuildSpreadQuote");
    let alias = fake(&v, "CvType", "QuoteAlias");
    let engine_path = shadow_path_for(r, s, "model/engine.go");
    let code = read_text(s, &engine_path);
    let local = v
        .l3_symbols
        .get_forward("zorbix")
        .expect("safe local retains its own alias");
    assert!(local.starts_with("cvSym"));
    assert!(
        code.contains(&format!("{{{}: {}}}", fake(&v, "cvFld", "zorbix"), local)),
        "{}",
        code
    );
    for token in [
        engine, quote, compute, field, limit, count, adjust, kind, alias,
    ] {
        assert!(code.contains(token), "{}", code);
    }
    assert!(code.contains("`json:\"edge_amount\" db:\"edge_amount\" yaml:\"edge_amount\"`"));
    let main_path = shadow_path_for(r, s, "main.go");
    let main = read_text(s, &main_path);
    assert!(
        main.contains("func main()") && main.contains(builder) && main.contains(field),
        "{}",
        main
    );
    assert!(read_text(s, &shadow_path_for(r, s, "model/lookup.go")).contains(") Error() string"));
    go(s);
    audit(s);
    let shadow_dir = Path::new(&engine_path).parent().unwrap();
    let ai = format!(
        "package model\nfunc Review() int {{ return {}{{}}.{}().{} + {} }}\n",
        engine, compute, field, limit
    );
    write_text(s, shadow_dir.join("review.go").to_str().unwrap(), &ai);
    let changed = code.replace(&format!("{} = 5", limit), &format!("{} = 7", limit));
    assert_ne!(changed, code);
    write_text(s, &engine_path, &changed);
    go(s);
    restore(r, s);
    assert_eq!(read_text(r,"model/review.go"), "package model\nfunc Review() int { return ArbitrageEngine{}.ComputeOptimalSpread().EdgeAmount + DefaultLimit }\n");
    assert_eq!(
        read_text(r, "model/engine.go"),
        before.replace("const DefaultLimit = 5", "const DefaultLimit = 7")
    );
    go(r);
}

#[test]
fn javac_builds_renamed_files_imports_and_mybatis_types_through_restore() {
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(
        r,
        "market/ArbitragePricingEngine.java",
        r#"package market;
public class ArbitragePricingEngine {
    public ArbitragePricingEngine() {}
    public SpreadQuote computeOptimalSpread(int edge) { return new SpreadQuote(edge); }
}

"#,
    );
    write_text(
        r,
        "market/SpreadQuote.java",
        r#"package market;
public class SpreadQuote {
    public final int quotedEdge;
    private int baseRate;
    public SpreadQuote(int n) { quotedEdge = n; }
    public int getBaseRate() { return baseRate; }
    public void setBaseRate(int rate) { this.baseRate = rate; }
    @Override public String toString() { return "SpreadQuote(" + Integer.toString(quotedEdge) + ")"; }
}
"#,
    );
    write_text(
        r,
        "app/OrderMatcher.java",
        r#"package app;
import market.ArbitragePricingEngine;
import market.SpreadQuote;
public class OrderMatcher {
    public static void main(String[] args) {
        ArbitragePricingEngine engine = new ArbitragePricingEngine();
        SpreadQuote quote = engine.computeOptimalSpread(2);
        System.out.println(quote.quotedEdge);
    }
}
"#,
    );
    write_text(
        r,
        "mapping.xml",
        r#"<mapper namespace="market.ArbitragePricingEngine">
    <resultMap id="view" type="market.SpreadQuote"><result column="rate" property="baseRate"/></resultMap>
    <select id="load" parameterType="market.SpreadQuote" resultType="market.SpreadQuote">
        SELECT rate FROM quotes WHERE rate = #{baseRate}
    </select>
</mapper>
"#,
    );
    export(r, s);
    let v = load_vault(r);
    let engine = fake(&v, "CvType", "ArbitragePricingEngine");
    let quote = fake(&v, "CvType", "SpreadQuote");
    let entry = fake(&v, "CvType", "OrderMatcher");
    let compute = fake(&v, "cvFn", "computeOptimalSpread");
    let field = fake(&v, "cvFld", "quotedEdge");
    let shadow_file = |file| shadow_path_for(r, s, file);
    let ep = shadow_file("market/ArbitragePricingEngine.java");
    let qp = shadow_file("market/SpreadQuote.java");
    let mp = shadow_file("app/OrderMatcher.java");
    assert!(
        ep.ends_with(&format!("/{}.java", engine))
            && qp.ends_with(&format!("/{}.java", quote))
            && mp.ends_with(&format!("/{}.java", entry))
    );
    let ec = read_text(s, &ep);
    assert!(ec.contains(&format!("public {}()", engine)) && ec.contains(compute));
    let qc = read_text(s, &qp);
    assert!(
        qc.contains(&format!("\"{}(\"", quote)) && !qc.contains("SpreadQuote"),
        "{}",
        qc
    );
    assert!(qc.contains("toString()") && qc.contains("getBaseRate()") && qc.contains(field));
    let mc = read_text(s, &mp);
    let before = read_text(r, "app/OrderMatcher.java");
    assert!(mc.contains(" main(") && mc.contains(compute) && mc.contains(field));
    let xml = read_text(s, &shadow_file("mapping.xml"));
    let pkg = ec
        .lines()
        .next()
        .unwrap()
        .trim_start_matches("package ")
        .trim_end_matches(';');
    assert!(
        xml.contains(&format!("namespace=\"{}.{}\"", pkg, engine)),
        "{}",
        xml
    );
    for attr in ["type", "parameterType", "resultType"] {
        assert!(
            xml.contains(&format!("{}=\"{}.{}\"", attr, pkg, quote)),
            "{}",
            xml
        );
    }
    assert!(xml.contains("property=\"baseRate\"") && xml.contains("#{baseRate}"));
    javac(s);
    audit(s);
    let changed = mc.replace(&format!(".{}(2)", compute), &format!(".{}(6)", compute));
    assert_ne!(mc, changed);
    write_text(s, &mp, &changed);
    write_text(s,"app/Review.java",&format!("package app;\nimport {}.{};\npublic class Review {{ public int check() {{ return new {}().{}(3).{}; }} }}\n",pkg,engine,engine,compute,field));
    write_text(
        s,
        &format!("app/{}Helper.java", engine),
        &format!(
            "package app;\npublic class {}Helper extends Review {{}}\n",
            engine
        ),
    );
    javac(s);
    restore(r, s);
    assert_eq!(read_text(r,"app/Review.java"),"package app;\nimport market.ArbitragePricingEngine;\npublic class Review { public int check() { return new ArbitragePricingEngine().computeOptimalSpread(3).quotedEdge; } }\n");
    assert_eq!(
        read_text(r, "app/OrderMatcher.java"),
        before.replace(".computeOptimalSpread(2)", ".computeOptimalSpread(6)")
    );
    assert_eq!(
        read_text(r, "app/ArbitragePricingEngineHelper.java"),
        "package app;\npublic class ArbitragePricingEngineHelper extends Review {}\n"
    );
    javac(r);
}

#[test]
fn java_unresolved_receivers_and_inherited_contracts_veto_the_entire_rename() {
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(
        r,
        "Ledger.java",
        r#"public class Ledger {
    public int subtract(int n) { return n; }
    public int get(int n) { return n; }
    public int ttype;
    public String value = "ok";
    public int computeSpread() { return 4; }
}
"#,
    );
    write_text(
        r,
        "Consumer.java",
        r#"import java.util.List;
import java.math.BigDecimal;
import java.util.function.Function;
import java.util.ArrayList;
import java.io.StreamTokenizer;
class Adapter extends ArrayList<String> { public int customHook() { return size(); } }
class ChildAdapter extends Adapter { public int secondHook() { return customHook(); } }
interface Hook { int compatible(); }
class Consumer implements Hook {
    @Override public int compatible() { return 1; }
    @SuppressWarnings(value="unused")
    int apply(Ledger engine, List<String> xs, BigDecimal a, StreamTokenizer tokens) {
        Function<BigDecimal,BigDecimal> change = x -> x.subtract(a);
        return xs.get(0).length() + engine.get(2) + change.apply(a).intValue()
            + engine.computeSpread() + tokens.ttype + engine.ttype;
    }
}
"#,
    );
    export(r, s);
    let v = load_vault(r);
    let code = read_text(s, &shadow_path_for(r, s, "Ledger.java"));
    let other = read_text(s, &shadow_path_for(r, s, "Consumer.java"));
    for name in ["subtract", "get"] {
        assert!(code.contains(&format!(" {}(", name)), "{}", code);
    }
    for name in ["customHook", "secondHook", "compatible"] {
        assert!(other.contains(&format!(" {}(", name)), "{}", other);
    }
    assert!(
        other.contains(".subtract(")
            && other.contains(".get(")
            && other.contains("value=\"unused\"")
    );
    assert!(code.contains(fake(&v, "cvFn", "computeSpread")));
    javac(s);
}

#[test]
fn go_external_package_members_and_external_instance_members_stay_external() {
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(r, "go.mod", "module example.test/app\n\ngo 1.17\n");
    write_text(
        r,
        "items.go",
        r#"package sample
type Request struct { Method string }
type Book struct {}
func Sprintf() {}
func (Book) Sub(a int) int { return a }
func (Book) GoString() string { return "ok" }
func (Book) Deadline() {}
func TestBoundary() {}
func BenchmarkBoundary() {}
func ExampleBoundary() {}
func FuzzBoundary() {}
func (Book) OrderSpread() Request { return Request{Method: "ok"} }
"#,
    );
    write_text(
        r,
        "use.go",
        r#"package sample
import "fmt"
import "net/http"
import "math/big"
import "io"
type streamBook struct{}
func (*streamBook) WriteTo(io.Writer) (int64,error) { return 0,nil }
var _ io.WriterTo = (*streamBook)(nil)
func use(req *http.Request, a *big.Int, b Book) string {
    _ = http.Request{Method: "ok"}
    _ = a.Sub(a,a)
    return fmt.Sprintf("%s", req.Method + b.OrderSpread().Method)
}
"#,
    );
    export(r, s);
    let v = load_vault(r);
    let items = read_text(s, &shadow_path_for(r, s, "items.go"));
    for name in [
        "Sprintf",
        "Sub",
        "GoString",
        "Deadline",
        "TestBoundary",
        "BenchmarkBoundary",
        "ExampleBoundary",
        "FuzzBoundary",
    ] {
        assert!(items.contains(&format!(" {}(", name)), "{}", items);
    }
    assert!(items.contains("type Request struct { Method string }"));
    assert!(items.contains(fake(&v, "CvFn", "OrderSpread")));
    assert!(read_text(s, &shadow_path_for(r, s, "use.go")).contains(") WriteTo("));
    go(s);
}

#[test]
fn l3_shape_is_not_a_secret_or_unknown_vocabulary_exemption() {
    use cosveil::vault::is_cosveil_l3_symbol;
    for pre in [
        "CvType", "cvType", "CvFn", "cvFn", "CvFld", "cvFld", "CvVar", "cvVar", "CvSym", "cvSym",
    ] {
        assert!(is_cosveil_l3_symbol(&format!("{}123456", pre)));
        for tail in ["", "12345", "1234567", "１２３４５６", "123456Zqxvorn"] {
            assert!(!is_cosveil_l3_symbol(&format!("{}{}", pre, tail)));
        }
    }
    let root = TempDir::new().unwrap();
    write_text(
        root.path(),
        "application.properties",
        "password=CvFn123456\n",
    );
    let report = run_cosveil(&["audit", root.path().to_str().unwrap(), "--json"], None);
    assert_eq!(report.code, 2, "{}", report.combined());
    assert!(
        report.stdout.contains("connection_secret"),
        "{}",
        report.combined()
    );
    write_text(
        root.path(),
        "application.properties",
        "name=CvFn123456Zqxvorn\n",
    );
    let report = run_cosveil(&["audit", root.path().to_str().unwrap(), "--json"], None);
    assert_eq!(report.code, 2, "{}", report.combined());
    assert!(
        report.stdout.contains("unknown_vocabulary"),
        "{}",
        report.combined()
    );
}

#[test]
fn later_external_collision_retires_forward_alias_without_losing_older_shadow() {
    let (repo, s1, s2) = (
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
    );
    let r = repo.path();
    write_text(
        r,
        "PriceBook.java",
        "public class PriceBook { public long subtract(long a) { return a; } }\n",
    );
    export(r, s1.path());
    let old = load_vault(r);
    let method = fake(&old, "cvFn", "subtract");
    let class = fake(&old, "CvType", "PriceBook");
    write_text(r,"NewUse.java","import java.math.BigDecimal;\nclass NewUse { BigDecimal apply(BigDecimal a) { return a.subtract(a); } }\n");
    run_cosveil(
        &[
            "export",
            r.to_str().unwrap(),
            "--level",
            "l3",
            "--out",
            s2.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("re-index changed receiver evidence");
    let changed = read_text(s2.path(), &shadow_path_for(r, s2.path(), "PriceBook.java"));
    assert!(changed.contains(&format!("class {}", class)) && changed.contains("long subtract("));
    javac(s2.path());
    write_text(
        s1.path(),
        "Review.java",
        &format!(
            "class Review {{ long check({} b) {{ return b.{}(2); }} }}\n",
            class, method
        ),
    );
    restore(r, s1.path());
    assert_eq!(
        read_text(r, "Review.java"),
        "class Review { long check(PriceBook b) { return b.subtract(2); } }\n"
    );
    javac(r);
}

#[test]
fn record_component_compact_constructor_and_implicit_accessor_share_tokens() {
    // Exercise the locked grammar even on JDK 11 hosts, where javac cannot parse records.
    let (repo, shadow) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (r, s) = (repo.path(), shadow.path());
    write_text(r,"SpreadQuote.java","public record SpreadQuote(int quotedEdge) { public SpreadQuote { if (quotedEdge < 0) throw new IllegalArgumentException(); } }\n");
    write_text(
        r,
        "Use.java",
        "class Use { int read(SpreadQuote q) { return q.quotedEdge(); } }\n",
    );
    export(r, s);
    let v = load_vault(r);
    let ty = fake(&v, "CvType", "SpreadQuote");
    let fld = fake(&v, "cvFld", "quotedEdge");
    let file = read_text(s, &format!("{}.java", ty));
    assert!(
        file.contains(&format!("record {}(int {})", ty, fld))
            && file.contains(&format!("public {} {{ if ({} < 0)", ty, fld)),
        "{}",
        file
    );
    assert!(read_text(s, &shadow_path_for(r, s, "Use.java")).contains(&format!(".{}()", fld)));
}
