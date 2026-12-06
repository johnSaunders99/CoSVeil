use cosveil::{
    discovery::{discover, Category},
    lang::analyze_file,
    mapper::{anonymize_content, discover_repo_vocabulary, reverse_map_content},
    types::{AnonymizationLevel as L, EffectiveCommentPolicy as C, LanguageKind as K, SymbolKind},
    Config, Vault,
};
use std::path::{Path, PathBuf};

#[test]
fn an_unavailable_child_does_not_disclose_a_private_package_or_manifest_suffix() {
    let mut cfg = Config::default();
    cfg.stem_glossary.insert("acme".into(), "velrik".into());
    let path = Path::new("acme/service.py");
    let src="import acme.optional_plugin as acme_adapter\nfrom .acme_extras import Adapter\nprint(acme_adapter.unknown_call())\n";
    let mut v = Vault::new_deterministic("python-incomplete-import");
    discover_repo_vocabulary(&[(path.into(), src.into())], &cfg, &mut v).unwrap();
    let out = anonymize_content(src, path, K::Python, L::L3, C::Keep, &mut v, &cfg).unwrap();
    assert!(
        !out.contains("acme") && out.contains("velrik_adapter.unknown_call()"),
        "{}",
        out
    );
    assert_eq!(
        reverse_map_content(&out, path, K::Python, L::L3, &v, &cfg),
        src
    );
    let manifest = "requirements-acme.txt";
    let mapped = cosveil::mapper::map_file_path(
        manifest,
        K::PlainText,
        &Default::default(),
        L::L2,
        &mut v,
        &cfg,
    )
    .unwrap();
    assert_eq!(mapped, "requirements-velrik.txt");
}
#[test]
fn ast_import_roles_fstrings_and_pyi_share_a_grammar() {
    let src = r#"from __future__ import annotations
from ..models import (
    Ledger as Record,
    balance,
)
from . import helper
import foo.bar, os.path as osp
from pydantic import BaseModel
class Invoice(BaseModel):
    account: str
    @property
    def display(self) -> str:
        """內部"""
        return f"{self.account!r:>{len(self.account)}} # inside"
# outside
"#;
    let p = Path::new("api.pyi");
    assert_eq!(K::from_path(p), K::Python);
    let a = analyze_file(src, p, &Config::default());
    assert!(a.python_syntax_valid);
    for name in [
        "..models",
        "Ledger",
        "balance",
        ".",
        "helper",
        "foo.bar",
        "os.path",
        "BaseModel",
    ] {
        assert!(
            a.imports.iter().any(|i| i.raw_path == name),
            "missing {}",
            name
        );
    }
    assert!(a.imports.iter().any(|i| i.raw_path == "os.path"
        && i.alias.as_deref() == Some("osp")
        && i.is_external_protected));
    assert!(a.imports.iter().any(|i| i.raw_path == "Ledger"
        && i.alias.as_deref() == Some("Record")
        && !i.is_external_protected));
    for i in &a.imports {
        assert_eq!(
            &src[i.span.start..i.span.end]
                .split_whitespace()
                .collect::<String>(),
            &i.raw_path
        );
    }
    for (name, k) in [
        ("Invoice", SymbolKind::ClassDecl),
        ("account", SymbolKind::FieldDecl),
        ("display", SymbolKind::MethodDecl),
        ("property", SymbolKind::Annotation),
        ("self", SymbolKind::ParameterDecl),
    ] {
        assert!(
            a.tokens.iter().any(|t| t.text == name && t.kind == k),
            "missing {} {:?}",
            name,
            k
        );
    }
    assert_eq!(a.comments.len(), 2);
    assert!(a.comments.iter().any(|c| c.is_doc && c.has_non_ascii));
    let len = src.find("len(self").unwrap();
    assert!(a
        .python_literal_parts
        .iter()
        .all(|(s, _)| len < s.start || len >= s.end));
    assert!(a
        .python_literal_parts
        .iter()
        .any(|(s, _)| src[s.start..s.end].contains("# inside")));
}

#[test]
fn manifests_are_structural_not_executable_and_schema_evidence_is_specific() {
    let files=vec![
        ("pyproject.toml",r#"[project]
name = "phoenix"
dependencies = ["pydantic>=2", "custom-widget[extra]>=1; python_version > '3.8'"]
[project.optional-dependencies]
dev = ["pytest"]
[tool.poetry]
name = "raven"
[tool.poetry.dependencies]
python = ">=3.8"
sqlalchemy = "^2"
"#),
        ("requirements-dev.txt","-r req.txt\n-e ../local\n# comment\nhttpx[http2]==0.25\nPyYAML>=6\nhttps://invalid.example/pkg.whl\ngit+https://invalid.example/dependency.git\n"),
        ("setup.cfg","[other]\nname = wrongowner\n[metadata]\nname = comet\n[options]\ninstall_requires =\n  fastapi>=0.9\n  click\n"),
        ("setup.py","from setuptools import setup\nraise RuntimeError('must never execute')\nsetup(name='falcon', install_requires=['jinja2','alembic'])\n"),
        ("db.py","from pydantic import BaseModel\nfrom sqlalchemy import Column, Table\nclass Row(BaseModel):\n    __tablename__ = 'shipment'\n    invoice: int\n    amount = Column('tariff')\nother = Table('balance')\nSQL = '''CREATE TABLE receipt (id integer, coupon TEXT, price DECIMAL(5,2), CHECK (price > 0))'''\n# from fake import fake\n")
    ].into_iter().map(|(p,s)|(PathBuf::from(p),s.into())).collect::<Vec<_>>();
    let d = discover(&files, &Config::default());
    for p in ["phoenix", "raven", "comet", "falcon"] {
        assert!(
            d.findings
                .iter()
                .any(|f| f.term == p && f.category == Category::OrgOrProject),
            "{}",
            p
        );
    }
    assert!(!d
        .findings
        .iter()
        .any(|f| f.term == "wrongowner" && f.category == Category::OrgOrProject));
    for p in [
        "pydantic",
        "custom-widget",
        "pytest",
        "sqlalchemy",
        "httpx",
        "pyyaml",
        "fastapi",
        "click",
        "jinja2",
        "alembic",
    ] {
        assert!(d.dependencies.contains(p), "{}", p);
    }
    for p in ["git", "https", "local", "python_version", "invalid"] {
        assert!(!d.dependencies.contains(p), "{}", p);
    }
    for p in [
        "shipment", "invoice", "tariff", "balance", "receipt", "coupon", "price",
    ] {
        assert!(
            d.findings
                .iter()
                .any(|f| f.term == p && f.category == Category::DomainEntity),
            "{}",
            p
        );
    }
}

#[test]
fn l1_preserves_interpolation_expressions_but_never_credential_fragments() {
    let src = r#"from typing import Optional
from company.internal import service
# Contact sunny@private.invalid on 10.22.1.7. Backup password=weak-comment-key
def render(account, width, secret: Optional[str] = None):
    """Host service.raven.internal and /home/alice/private/key."""
    api_key: str = f"weak-prefix{account!r:>{width}}weak-tail"
    credentials = {'password': r'''a weak
multiline secret'''}
    raw = rf"/home/alice/{account}/report"
    sql = """SELECT 'SKip7Vq9Xm4N2bP8KfZ3W5cL'"""
    auth_token = f"{'weak-interpolated-literal'}"
    return api_key, credentials, raw, sql, auth_token
"#;
    let path = Path::new("source.py");
    let cfg = Config::default();
    let mut v = Vault::new_deterministic("py-l1");
    let out = anonymize_content(src, path, K::Python, L::L1, C::Keep, &mut v, &cfg).unwrap();
    for bad in [
        "sunny@private.invalid",
        "10.22.1.7",
        "service.raven.internal",
        "/home/alice",
        "weak-prefix",
        "weak-tail",
        "weak-comment-key",
        "weak-interpolated-literal",
        "a weak",
        "multiline secret",
        "SKip7Vq9Xm4N2bP8KfZ3W5cL",
    ] {
        assert!(!out.contains(bad), "leaked {} in {}", bad, out);
    }
    for keep in [
        "from company.internal import service",
        "{account!r:>{width}}",
        "{account}/report",
        "secret: Optional[str] = None",
    ] {
        assert!(out.contains(keep), "{}\n{}", keep, out);
    }
    assert!(analyze_file(&out, path, &cfg).python_syntax_valid);
    assert_eq!(
        reverse_map_content(&out, path, K::Python, L::L1, &v, &cfg),
        src
    );
}

#[test]
fn unknown_receivers_properties_and_external_contracts_keep_spelling() {
    let src = r#"import os as operating
from abc import ABC, abstractmethod
from pydantic import BaseModel as Model
import pytest
@pytest.fixture
def enterprise_fixture(): return 3
def test_accounting(enterprise_fixture): assert enterprise_fixture == 3
class Contract(ABC):
    @abstractmethod
    def settle(self): ...
class Receipt(Model):
    @property
    def payout(self): return 3
    def model_validate(self): return self
    def setUp(self): pass
    def test_special(self): pass
class Owned:
    def chargeback(self): return 1
    def compute(self): return 2
def callback(unknown):
    return unknown.chargeback(), operating.path.realpath("."), Owned().compute()
"#;
    let p = Path::new("app.py");
    let cfg = Config::default();
    let mut v = Vault::new_deterministic("python-contracts");
    discover_repo_vocabulary(&[(p.into(), src.into())], &cfg, &mut v).unwrap();
    let out = anonymize_content(src, p, K::Python, L::L3, C::Strip, &mut v, &cfg).unwrap();
    for keep in [
        "abstractmethod",
        "def settle(self)",
        "@property",
        "def payout(self)",
        "def model_validate(self)",
        "def setUp(self)",
        "def test_special(self)",
        "def enterprise_fixture()",
        "def test_accounting(enterprise_fixture)",
        "def chargeback(self)",
        ".chargeback()",
        "operating.path.realpath",
    ] {
        assert!(out.contains(keep), "{}\n{}", keep, out);
    }
    assert!(!out.contains("def compute("));
    assert_eq!(
        reverse_map_content(&out, p, K::Python, L::L3, &v, &cfg),
        src
    );
}

#[test]
fn string_prefixes_escapes_and_nested_fstring_format_are_reversible() {
    let src = r#"def _total(valued, width):
    marker = r"\segment\acme"
    other = '\nacme'
    return f"{valued:{width}}", marker, other
"#;
    let path = Path::new("esc.py");
    let mut cfg = Config::default();
    cfg.stem_glossary.insert("acme".into(), "velrik".into());
    let mut v = Vault::new_deterministic("python-escape");
    discover_repo_vocabulary(&[(path.into(), src.into())], &cfg, &mut v).unwrap();
    let out = anonymize_content(src, path, K::Python, L::L3, C::Keep, &mut v, &cfg).unwrap();
    assert!(
        out.contains(r"\nvelrik") && out.contains(r"\velrik"),
        "{}",
        out
    );
    assert!(
        out.contains("def _CvFn") && out.contains("{CvSym") && !out.contains("{width}"),
        "{}",
        out
    );
    assert_eq!(
        reverse_map_content(&out, path, K::Python, L::L3, &v, &cfg),
        src
    );
}
