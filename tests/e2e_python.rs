mod common;
use common::{load_shadow_state, load_vault, read_text, run_cosveil, shadow_path_for, write_text};
use std::{fs, path::Path, process::Command};
use tempfile::TempDir;

const MODELS: &str = r#""""薪資資料模型。
只在本機保留。"""
from dataclasses import dataclass
import sqlite3

@dataclass
class Ledger:
    amount: int

    def label(self) -> str:
        # 這是內部說明
        return f"${self.amount:04d}"  # 保留行尾註解

class Report:
    def __init__(self, item: Ledger):
        self._entry = item

    def __str__(self) -> str:
        return self._entry.label()

    @property
    def display(self):
        return str(self)
"#;
const SERVICE: &str = r#"from .models import Ledger, Report
from .lib import helper
from acme_payroll.models import Ledger as Book
import acme_payroll.models as accounting
from unittest.mock import patch
import sqlite3

API_SECRET: str = 'weak-fixture-credential'
QUERY = '''CREATE TABLE wage_journal (amount integer)'''
def _period() -> int:
    return 3

async def summarize(amount: int) -> str:
    db = sqlite3.connect(":memory:")
    db.execute(QUERY)
    db.close()
    entry = Book(amount=amount)
    assert isinstance(entry, accounting.Ledger)
    result = Report(entry)
    assert result.display == helper.preview(entry)
    with patch("acme_payroll.service._period", return_value=4):
        assert _period() == 4
    return f"{result}!"
"#;
const MAIN: &str =
    "from .service import summarize\nimport asyncio\nprint(asyncio.run(summarize(7)))\n";
#[test]
fn python_audit_checks_data_without_treating_type_annotations_as_passwords() {
    let t = TempDir::new().unwrap();
    let dir = t.path().to_str().unwrap();
    write_text(t.path(),"sample.py","from typing import Optional\nfrom app.internal import model\nsecret: Optional[str] = None\npassword: str = ''\n");
    run_cosveil(&["audit", dir], None)
        .assert_success("annotations and module selectors are not credentials or hosts");
    let secret = "plain-weak-fixture";
    write_text(t.path(),"sample.py",&format!("from typing import Optional\n# Reach audit@fixture.internal\nsecret: Optional[str] = f'{}{{1}}tail'\ndef worker():\n    '''Endpoint warehouse.private.internal\n    at 10.15.4.2.'''\n",secret));
    let hit = run_cosveil(&["audit", dir], None);
    assert_eq!(hit.code, 2);
    let log = hit.combined();
    for category in [
        "high_entropy_secret",
        "email_address",
        "internal_domain",
        "internal_ip",
    ] {
        assert!(log.contains(category), "missing {}\n{}", category, log);
    }
    assert!(!log.contains(secret));
}
fn fixture(root: &Path) {
    write_text(root,"pyproject.toml","[project]\nname = \"acme-payroll\"\nversion = \"1.0\"\ndependencies = [\"pydantic>=2\", \"sqlalchemy\", \"pyyaml\"]\n");
    write_text(
        root,
        "acme_payroll/__init__.py",
        "from .models import Ledger\n__all__ = ['Ledger']\n",
    );
    write_text(root, "acme_payroll/__main__.py", MAIN);
    write_text(root, "acme_payroll/models.py", MODELS);
    write_text(root, "acme_payroll/service.py", SERVICE);
    write_text(
        root,
        "acme_payroll/service.pyi",
        "async def summarize(amount: int) -> str: ...\n",
    );
    write_text(root, "acme_payroll/lib/__init__.py", "");
    write_text(root,"acme_payroll/lib/helper.py","from ..models import Ledger\n\ndef preview(entry: Ledger) -> str: # body comment one\n    # body comment two\n    return entry.label() # body comment three\n    # body comment four\n");
    write_text(root, "acme_payroll/unrelated.py", "unused = 99\n");
}
fn py(root: &Path, args: &[&str], cache: &Path) -> String {
    let python = if cfg!(windows) { "python" } else { "python3" };
    let out = Command::new(python)
        .args(["-B", "-s"])
        .args(args)
        .current_dir(root)
        .env("PYTHONPATH", "")
        .env("PYTHONPYCACHEPREFIX", cache)
        .env("PYTHONUTF8", "1")
        .output()
        .expect("Python 3 required for offline runtime acceptance");
    assert!(
        out.status.success(),
        "{:?}\n{}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().into()
}

#[test]
fn selective_python_resolves_a_local_stdlib_namesake_and_keeps_setup_full() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let cache = t.path().join("cache");
    write_text(
        &repo,
        "main.py",
        "from mailbox import stamp\nprint(stamp())\n",
    );
    write_text(&repo, "mailbox.py", "def stamp():\n    return 4783\n");
    write_text(&repo, "setup.py", "def build_label():\n    return 6427\n");
    write_text(&repo, "requirements-dev.txt", "pyyaml\n");
    let r = repo.to_str().unwrap();
    run_cosveil(&["init", r], None).assert_success("init namesake project");
    for mode in ["full", "skeleton"] {
        let shadow = t.path().join(mode);
        run_cosveil(
            &[
                "export",
                r,
                "--out",
                shadow.to_str().unwrap(),
                "--only",
                "main.py",
                "--deps",
                mode,
                "--level",
                "l3",
            ],
            None,
        )
        .assert_success("slice flat project");
        let store = load_shadow_state(&repo);
        let files = &store.find_for_shadow(&shadow).unwrap().files_by_original;
        assert_eq!(files["mailbox.py"].is_skeleton, mode == "skeleton");
        assert!(!files["setup.py"].is_skeleton && !files["requirements-dev.txt"].is_skeleton);
        assert!(read_text(&shadow, &files["setup.py"].shadow_path).contains("return 6427"));
        if mode == "full" {
            assert_eq!(
                py(&shadow, &[&files["main.py"].shadow_path], &cache),
                "4783"
            );
        } else {
            assert!(!read_text(&shadow, &files["mailbox.py"].shadow_path).contains("4783"));
        }
    }
}

#[test]
fn skeleton_stubs_lambdas_inside_signatures_decorators_and_module_scope() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    let r = repo.to_str().unwrap();
    write_text(&repo, "main.py", "from rules import quote\n");
    write_text(
        &repo,
        "rules.py",
        r#"identity = lambda x: x * 451
def wrap(callback): return callback
@wrap(lambda n: n * 523)
def quote(n: int, rule=lambda x: x * 731 + 19): return rule(n)
async def delayed(rule=lambda x=(lambda y: y * 853): x(617)):
    # signature and async body must not ship the formulas
    return rule()
"#,
    );
    run_cosveil(&["init", r], None).assert_success("init lambda fixture");
    run_cosveil(
        &[
            "export",
            r,
            "--out",
            shadow.to_str().unwrap(),
            "--only",
            "main.py",
            "--deps",
            "skeleton",
        ],
        None,
    )
    .assert_success("slice with lambda defaults");
    let dep = shadow_path_for(&repo, &shadow, "rules.py");
    let source = read_text(&shadow, &dep);
    for body in ["451", "523", "731", "19", "853", "617", "must not ship"] {
        assert!(!source.contains(body), "found {} in {}", body, source);
    }
    assert_eq!(source.matches(" None").count(), 5, "{}", source);
    assert!(source.contains("async def") && source.contains(": int"));
    py(
        &shadow,
        &["-m", "py_compile", &dep],
        &t.path().join("cache"),
    );
}

#[test]
fn l3_dataclass_replacement_and_forwarded_constructor_keywords_execute() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    let r = repo.to_str().unwrap();
    write_text(&repo, "models.py", "import dataclasses as dc\n@dc.dataclass(frozen=True)\nclass Quote:\n    amount: int\n    payroll_code: int = 0\n    unit: int = 1\n");
    write_text(
        &repo,
        "main.py",
        r#"from dataclasses import replace
import dataclasses as dc
from functools import partial
from models import Quote
assert replace(Quote(1), amount=2).amount == 2
obj = Quote(3, payroll_code=4)
assert dc.replace(obj, payroll_code=5).payroll_code == 5
updated = dc.replace(replace(obj, amount=6), payroll_code=8)
assert (updated.amount, updated.payroll_code) == (6, 8)
factory = partial(Quote, unit=7)
print(factory(9).unit)
"#,
    );
    run_cosveil(&["init", r], None).assert_success("init dataclass fixture");
    let mut cfg = cosveil::Config::load(&repo).unwrap();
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
    .assert_success("export dataclass helpers");
    let main = shadow_path_for(&repo, &shadow, "main.py");
    assert!(read_text(&shadow, &main).contains("velrik_code="));
    assert_eq!(py(&shadow, &[&main], &t.path().join("cache")), "7");
}

#[test]
fn dynamic_dataclass_keys_execute_and_restore_at_l3() {
    let models = r#"from dataclasses import dataclass as record
@record
class Base:
    amount: int
@record
class Quote(Base):
    payroll_code: int = 0
@record
class Delivery(Base):
    dispatch_slot: int
@record
class Express(Delivery):
    route_slot: int
@record
class Receipt:
    dock_slot: int
@record
class Unrelated:
    cargo_slot: int
"#;
    let main = r#"import dataclasses as dc
from dataclasses import replace
from models import Quote, Receipt
import sys
changes = {"amount": 2}
assert replace(Quote(1), **changes).amount == 2
assert dc.replace(Quote(1), **{sys.argv[1]: 9}).amount == 9
assert replace(Quote(1), **{"payroll_code": 4, **changes}).payroll_code == 4
assert Receipt(**{sys.argv[3]: 5}).dock_slot == 5
"#;
    for receiver in ["exact", "base", "unknown"] {
        let t = TempDir::new().unwrap();
        let repo = t.path().join("repo");
        let shadow = t.path().join("shadow");
        let r = repo.to_str().unwrap();
        let mut program = main.to_owned();
        if receiver == "unknown" {
            program.push_str("from models import Delivery\ndef update(obj, keys):\n    return replace(obj, **keys)\nassert update(Delivery(1, 2), {sys.argv[2]: 3}).dispatch_slot == 3\n");
        } else if receiver == "base" {
            program.push_str(
                r#"from models import Base, Delivery, Express
def update(obj: Base, key):
    return replace(obj, **{key: 3})
assert update(Delivery(1, 2), sys.argv[2]) == Delivery(1, 3)
assert update(Express(1, 2, 4), sys.argv[4]) == Express(1, 2, 3)
"#,
            );
        }
        program.push_str("print(\"done\")\n");
        write_text(&repo, "models.py", models);
        write_text(&repo, "main.py", &program);
        run_cosveil(&["init", r], None).assert_success("init dynamic dataclass keys");
        let mut cfg = cosveil::Config::load(&repo).unwrap();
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
        .assert_success("export dynamic dataclass keys");
        let path = shadow_path_for(&repo, &shadow, "main.py");
        let execute = |root: &Path, script: &str| {
            py(
                root,
                &[script, "amount", "dispatch_slot", "dock_slot", "route_slot"],
                &t.path().join("cache"),
            )
        };
        assert_eq!(execute(&shadow, &path), "done");
        let module = read_text(&shadow, &shadow_path_for(&repo, &shadow, "models.py"));
        // A Quote is not a Delivery. A Base-typed value can be a Delivery or
        // an Express; only an unknown receiver could also be Unrelated.
        for field in ["dispatch_slot: int", "route_slot: int"] {
            assert_eq!(module.contains(field), receiver != "exact", "{}", module);
        }
        assert_eq!(
            module.contains("cargo_slot: int"),
            receiver == "unknown",
            "{}",
            module
        );
        assert!(
            module.contains("payroll_code: int") && module.contains("amount: int"),
            "{}",
            module
        );
        let edited = read_text(&shadow, &path).replace("\"done\"", "\"verified\"");
        write_text(&shadow, &path, &edited);
        run_cosveil(
            &["restore", r, "--from", shadow.to_str().unwrap(), "--apply"],
            None,
        )
        .assert_success("restore dataclass mapping calls");
        assert_eq!(read_text(&repo, "models.py"), models);
        assert_eq!(
            read_text(&repo, "main.py"),
            program.replace("\"done\"", "\"verified\"")
        );
        assert_eq!(execute(&repo, "main.py"), "verified");
    }
}
#[test]
fn enterprise_export_executes_and_restores_at_l2_and_l3() {
    let round_trip = |level: &str| {
        let temp = TempDir::new().unwrap();
        let repo = temp.path().join("repo");
        let shadow = temp.path().join("export");
        let cache = temp.path().join("cache");
        let (r, s) = (repo.to_str().unwrap(), shadow.to_str().unwrap());
        fixture(&repo);
        run_cosveil(&["init", r], None).assert_success("init Python project");
        run_cosveil(&["export", r, "--out", s, "--level", level], None)
            .assert_success("export Python package");
        let path = |orig: &str| shadow_path_for(&repo, &shadow, orig);
        let main = path("acme_payroll/__main__.py");
        let package = main.split('/').next().unwrap();
        assert_ne!(package, "acme_payroll");
        assert!(
            main.ends_with("/__main__.py")
                && path("acme_payroll/__init__.py").ends_with("/__init__.py")
        );
        let manifest = read_text(&shadow, "pyproject.toml");
        let metadata: toml::Value = manifest.parse().unwrap();
        let deps = metadata["project"]["dependencies"].as_array().unwrap();
        for expected in ["pydantic>=2", "sqlalchemy", "pyyaml"] {
            assert!(deps.iter().any(|d| d.as_str() == Some(expected)));
        }
        assert_ne!(metadata["project"]["name"].as_str(), Some("acme-payroll"));
        let model = path("acme_payroll/models.py");
        let service = path("acme_payroll/service.py");
        let stub = path("acme_payroll/service.pyi");
        let source = read_text(&shadow, &service);
        let classes = read_text(&shadow, &model);
        assert!(
            !source.contains("weak-fixture-credential") && !source.contains("acme_payroll"),
            "{}",
            source
        );
        assert!(!classes.contains("內部") && !classes.contains("薪資"));
        for expected in [
            "__init__",
            "__str__",
            "@property",
            "def display",
            "@dataclass",
        ] {
            assert!(classes.contains(expected), "{}\n{}", expected, classes);
        }
        if level == "l3" {
            assert!(
                source.contains("async def CvFn") && source.contains("def _CvFn"),
                "{}",
                source
            );
            for need in ["class CvType", "CvFld", "_CvFld"] {
                assert!(classes.contains(need), "{}\n{}", need, classes);
            }
            assert!(
                source.contains("CvVar") && source.contains("CvSym"),
                "{}",
                source
            );
        }
        py(
            &shadow,
            &["-m", "py_compile", &main, &model, &service, &stub],
            &cache,
        );
        assert_eq!(py(&shadow, &["-m", package], &cache), "$0007!");
        run_cosveil(&["audit", s], None).assert_success("standalone Python audit");
        let prompt = "```python\nfrom acme_payroll.service import summarize\n```\n";
        let masked = run_cosveil(
            &[
                "prompt", "--mask", "--repo", r, "--level", level, "--text", prompt,
            ],
            None,
        );
        masked.assert_success("python prompt mask");
        let restored = run_cosveil(
            &[
                "prompt",
                "--unmask",
                "--repo",
                r,
                "--level",
                level,
                "--text",
                &masked.stdout,
            ],
            None,
        );
        restored.assert_success("python prompt unmask");
        assert_eq!(restored.stdout.trim_end(), prompt.trim_end());
        let api = read_text(&shadow, &main);
        let name = api
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .last()
            .unwrap();
        assert!(masked.stdout.contains(name), "{}\n{}", api, masked.stdout);
        if level == "l2" {
            let raw = "```python\nAPI_SECRET: str = 'weak-fixture-credential'\n```\n";
            // Deliberately present a credential already in the original vault.
            let m = run_cosveil(
                &[
                    "prompt", "--mask", "--repo", r, "--level", "l1", "--text", raw,
                ],
                None,
            );
            m.assert_success("L1 Python fence");
            assert!(
                m.stdout.contains("API_SECRET: str = 'COSVEIL_")
                    && !m.stdout.contains("weak-fixture-credential")
            );
            let u = run_cosveil(
                &[
                    "prompt", "--unmask", "--repo", r, "--level", "l1", "--text", &m.stdout,
                ],
                None,
            );
            u.assert_success("unmask L1 Python fence");
            assert_eq!(u.stdout.trim_end(), raw.trim_end());
        }
        let private_prompt = "```python\nfrom acme_payroll.service import _period\n```\n";
        let pm = run_cosveil(
            &[
                "prompt",
                "--mask",
                "--repo",
                r,
                "--level",
                level,
                "--text",
                private_prompt,
            ],
            None,
        );
        pm.assert_success("prompt with private Python identifier");
        if level == "l3" {
            assert!(pm.stdout.contains("import _CvFn"), "{}", pm.stdout);
        }
        let pr = run_cosveil(
            &[
                "prompt", "--unmask", "--repo", r, "--level", level, "--text", &pm.stdout,
            ],
            None,
        );
        pr.assert_success("private prompt unmask");
        assert_eq!(pr.stdout.trim_end(), private_prompt.trim_end());
        write_text(&shadow, &model, &classes.replace(":04d}", ":05d}"));
        write_text(&shadow, &main, &api.replace("(7)", "(8)"));
        let new_path = format!("{}/{}_extra.py", package, package);
        write_text(
            &shadow,
            &new_path,
            &format!(
                "{}\nasync def {}_again():\n    return await {}(9)\n",
                api.lines().next().unwrap(),
                name,
                name
            ),
        );
        run_cosveil(&["restore", r, "--from", s, "--apply"], None)
            .assert_success("restore edited package");
        assert_eq!(
            read_text(&repo, "acme_payroll/models.py"),
            MODELS.replace(":04d}", ":05d}")
        );
        assert_eq!(read_text(&repo, "acme_payroll/service.py"), SERVICE);
        assert_eq!(read_text(&repo,"acme_payroll/acme_payroll_extra.py"),"from .service import summarize\nasync def summarize_again():\n    return await summarize(9)\n");
        assert_eq!(py(&repo, &["-m", "acme_payroll"], &cache), "$00008!");
        assert_eq!(py(&repo,&["-c","import asyncio; from acme_payroll.acme_payroll_extra import summarize_again; print(asyncio.run(summarize_again()))"],&cache),"$00009!");
    };
    // Each level owns its repo, shadow and Python cache; neither consumes the other.
    std::thread::scope(|s| {
        s.spawn(|| round_trip("l2"));
        round_trip("l3");
    });
}
#[test]
fn python_relative_slice_is_closed_and_skeletons_cannot_restore() {
    let temp = TempDir::new().unwrap();
    let repo = temp.path().join("repo");
    fixture(&repo);
    let r = repo.to_str().unwrap();
    run_cosveil(&["init", r], None).assert_success("init");
    for deps in ["none", "full", "skeleton"] {
        let shadow = temp.path().join(deps);
        let s = shadow.to_str().unwrap();
        let target = "acme_payroll/service.py";
        run_cosveil(
            &[
                "export", r, "--out", s, "--level", "l2", "--only", target, "--deps", deps,
            ],
            None,
        )
        .assert_success(deps);
        let store = load_shadow_state(&repo);
        let files = &store.find_for_shadow(&shadow).unwrap().files_by_original;
        assert!(!files[target].is_skeleton && !files.contains_key("acme_payroll/unrelated.py"));
        if deps == "none" {
            assert_eq!(files.len(), 1);
            continue;
        }
        for key in [
            "pyproject.toml",
            "acme_payroll/__init__.py",
            "acme_payroll/lib/__init__.py",
            "acme_payroll/models.py",
            "acme_payroll/lib/helper.py",
        ] {
            assert!(files.contains_key(key), "{}: {}", deps, key);
        }
        if deps == "skeleton" {
            let rec = &files["acme_payroll/lib/helper.py"];
            assert!(rec.is_skeleton);
            let body = read_text(&shadow, &rec.shadow_path);
            assert!(
                body.contains("raise NotImplementedError(\"cosveil:skeleton\")")
                    && !body.contains("body comment"),
                "{}",
                body
            );
            py(
                &shadow,
                &["-m", "py_compile", &rec.shadow_path],
                &temp.path().join("cache"),
            );
            fs::write(
                shadow.join(&rec.shadow_path),
                format!("{}\n# changed\n", body),
            )
            .unwrap();
            let attempted = run_cosveil(&["restore", r, "--from", s, "--apply"], None);
            assert_ne!(attempted.code, 0);
            assert!(read_text(&repo, "acme_payroll/lib/helper.py").contains("body comment four"));
        } else {
            assert!(!files["acme_payroll/lib/helper.py"].is_skeleton);
        }
    }
    load_vault(&repo);
}
