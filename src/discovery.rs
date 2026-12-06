//! Structural review is independent of the legacy mapper's default allocation rules.
//! Only fixed role labels and normalized identifiers cross the prompt boundary.
use crate::config::Config;
use crate::init::{extract_repo_tokens, walk_repo_files};
use crate::lang::{self, wordlists};
use crate::types::{decode_text_utf8_or_utf16, CosveilError, LanguageKind, Result, SymbolKind};
use crate::{l1, mapper, pinyin, stemmer};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Category {
    UnknownTerm,
    PinyinInternal,
    DomainEntity,
    OrgOrProject,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    High,
    Medium,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub term: String,
    pub category: Category,
    pub confidence: Confidence,
    pub signals: BTreeSet<String>,
    pub frequency: usize,
    pub example_roles: BTreeSet<String>,
}
#[derive(Default)]
pub struct Discovery {
    pub findings: Vec<Finding>,
    pub dependencies: BTreeSet<String>,
    imports: BTreeSet<String>,
    internal_modules: BTreeSet<String>,
}

const GENERIC: &[&str] = &[
    "com",
    "org",
    "io",
    "net",
    "cn",
    "internal",
    "pkg",
    "cmd",
    "app",
    "service",
    "api",
    "core",
    "common",
    "server",
    "client",
    "demo",
    "example",
    "github",
    "gitlab",
    "git",
    "www",
    "co",
    "dev",
    "src",
    "main",
    "java",
    "go",
    "mapper",
    "model",
    "dto",
    "entity",
    "controller",
    "impl",
    "domain",
    "repository",
    "dao",
    "http",
    "https",
    "public",
    "version",
    "list",
    "omitempty",
    "xml",
    "spring",
    "boot",
    "starter",
    "framework",
    "plugin",
    "plugins",
    "maven",
    "v1",
    "v2",
    "v3",
];
static SQL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)\b(?:create\s+(?:table|view)(?:\s+if\s+not\s+exists)?|from|join|into|update)\s+(?:[\x60"\[]?[a-z_][a-z_0-9]*[\x60"\]]?\s*\.\s*)*[\x60"\[]?([a-z_][a-z_0-9]*)"#).unwrap()
});
static TAG: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?:^|[\x60\s])(?:db|json):"([a-zA-Z_][a-zA-Z0-9_]*)[",]"#).unwrap());
static WORD: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z][A-Za-z0-9]*").unwrap());

pub(crate) fn read_inputs(root: &Path, cfg: &Config) -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    for f in walk_repo_files(root, cfg, None)? {
        if LanguageKind::from_path(&f.rel_path) == LanguageKind::Binary {
            continue;
        }
        let bytes = fs::read(&f.abs_path).map_err(|e| CosveilError::io(&f.abs_path, e))?;
        if let Some(s) = decode_text_utf8_or_utf16(&bytes) {
            out.push((f.rel_path, s));
        }
    }
    Ok(out)
}

pub(crate) fn known_oss_word(term: &str) -> bool {
    lang::python::known_package(term)
        || matches!(
            term,
            "alibaba"
                | "nacos"
                | "dubbo"
                | "hutool"
                | "fastjson"
                | "rocketmq"
                | "gin"
                | "gonic"
                | "gorm"
                | "viper"
                | "zap"
                | "cobra"
                | "redisson"
                | "sentinel"
                | "seata"
                | "mybatis"
                | "springframework"
                | "projectlombok"
                | "lombok"
                | "spf13"
        )
}

fn segments(s: &str) -> impl Iterator<Item = (usize, String)> + '_ {
    WORD.find_iter(s)
        .flat_map(|m| {
            let mut pos = m.start();
            stemmer::split_identifier(m.as_str())
                .into_iter()
                .map(move |seg| {
                    let start = pos;
                    pos += seg.raw.len();
                    (start, seg.normalized)
                })
        })
        .filter(|(_, t)| {
            t.len() >= 3
                && t.len() <= 64
                && !GENERIC.contains(&t.as_str())
                && !wordlists::is_synthetic_fake_stem(t)
                && !crate::vault::is_cosveil_l3_symbol(t)
        })
}

#[derive(Default)]
struct Index {
    terms: BTreeMap<String, Finding>,
    maven: Vec<(String, String)>,
    go_requires: BTreeSet<String>,
    python_requires: BTreeSet<String>,
    owned_groups: BTreeSet<String>,
    secret_words: BTreeSet<String>,
    internal_modules: BTreeSet<String>,
}
/// Deny both source and runtime spellings. This is review-only: the vault
/// continues to store the exact original bytes required for reversible export.
pub(crate) fn exclude_literal(words: &mut BTreeSet<String>, raw: &str) {
    crate::lang::literals::visit_spellings(raw, |text| {
        for word in extract_repo_tokens(text) {
            words.insert(stemmer::singularize(&word).0);
            words.insert(word);
        }
        words.extend(segments(text).map(|(_, s)| s));
    });
}

impl Index {
    fn record(
        &mut self,
        seen: &mut BTreeSet<(usize, String)>,
        base: usize,
        text: &str,
        category: Category,
        signal: &str,
        role: &str,
        cfg: &Config,
    ) {
        for (offset, term) in segments(text) {
            if cfg.protected_words.contains(&term) {
                continue;
            }
            let mut cat = category;
            if cat == Category::UnknownTerm {
                if !wordlists::is_protected_word(&term, &cfg.protected_words)
                    && !mapper::is_extra_tech_protected(&term)
                    && !known_oss_word(&term)
                    && pinyin::segmented(&term)
                {
                    cat = Category::PinyinInternal;
                }
            }
            let new = seen.insert((base + offset, term.clone()));
            let f = self.terms.entry(term.clone()).or_insert_with(|| Finding {
                term,
                category: cat,
                confidence: Confidence::Medium,
                signals: BTreeSet::new(),
                frequency: 0,
                example_roles: BTreeSet::new(),
            });
            f.category = f.category.max(cat);
            f.confidence = if f.category == Category::UnknownTerm {
                Confidence::Medium
            } else {
                Confidence::High
            };
            f.frequency += new as usize;
            f.signals.insert(signal.into());
            if cat == Category::PinyinInternal {
                f.signals.insert("multiple Mandarin syllables".into());
            }
            f.example_roles.insert(role.into());
        }
    }

    fn scan(&mut self, path: &Path, raw: &str, cfg: &Config) {
        let kind = LanguageKind::from_path(path);
        // Always use enabled secret detectors for review, even when the export policy is relaxed.
        let strict = Config::default();
        let mut safe = raw.as_bytes().to_vec();
        for m in {
            let mut matches = l1::detect_for_kind(raw, &strict, kind);
            if cfg.l1 != strict.l1 {
                matches.extend(l1::detect_for_kind(raw, cfg, kind));
            }
            matches
        } {
            exclude_literal(&mut self.secret_words, &m.raw);
            for b in &mut safe[m.span.start..m.span.end] {
                if !matches!(*b, b'\r' | b'\n') {
                    *b = b'_';
                }
            }
        }
        let source = String::from_utf8(safe).expect("whole UTF-8 spans scrubbed");
        if kind == LanguageKind::GoMod {
            self.internal_modules.extend(lang::go::module_prefixes(raw));
        }
        let a = lang::analyze_file(&source, path, cfg);
        if kind == LanguageKind::Proto {
            if let Some(go) = lang::proto::parse(&source).go_package {
                self.internal_modules.insert(go.split(';').next().unwrap().into());
            }
        }
        let manifest = lang::python::manifest::Manifest::read(path, &source);
        self.python_requires.extend(manifest.deps);
        let mut seen = BTreeSet::new();
        let mut add = |s: &str, at: usize, c, signal: &str, role: &str| {
            self.record(&mut seen, at, s, c, signal, role, cfg)
        };
        use Category::*;
        for name in &manifest.projects {
            add(
                name,
                source.find(name).unwrap_or(0),
                OrgOrProject,
                "Python distribution name",
                "project coordinate",
            );
        }

        let is_pom = path
            .file_name()
            .and_then(|s| s.to_str())
            .map_or(false, |s| s.eq_ignore_ascii_case("pom.xml"));
        let mut maven: BTreeMap<usize, (String, String)> = BTreeMap::new();
        let mut groups = Vec::new();
        for (signal, span) in &a.structural_spans {
            let s = &source[span.start..span.end];
            if matches!(
                signal.as_str(),
                "Python schema field" | "Python schema name" | "Python SQL relation"
            ) {
                add(s, span.start, DomainEntity, signal, "field or relation");
            } else if signal == "Java table annotation"
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                add(s, span.start, DomainEntity, signal, "table");
            } else if signal == "REST resource path" {
                let mut at = span.start;
                for part in s.split('/') {
                    if part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    {
                        add(part, at, DomainEntity, signal, "resource");
                    }
                    at += part.len() + 1;
                }
            } else if signal == "MyBatis type" {
                let noun = s.rsplit('.').next().unwrap_or(s);
                if noun.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    add(
                        noun,
                        span.end - noun.len(),
                        DomainEntity,
                        signal,
                        "mapped type",
                    );
                }
            } else if is_pom
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            {
                if signal == "pom.xml <groupId>" {
                    groups.push(s.to_string());
                }
                add(s, span.start, OrgOrProject, signal, "project coordinate");
            }
        }
        if is_pom {
            let inherits_group = groups.is_empty();
            for &(id, group, span) in &a.maven_coordinates {
                let value = &source[span.start..span.end];
                if a.maven_parents.contains(&id)
                    && group
                    && !lang::java::is_protected_maven_group(value, &strict)
                {
                    // Parent may be listed after its artifact or after other coordinates.
                    // A private parent is NOT evidence of a third-party framework.
                    groups.push(value.to_owned());
                    if inherits_group
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                    {
                        add(
                            value,
                            span.start,
                            OrgOrProject,
                            "pom.xml inherited <groupId>",
                            "project coordinate",
                        );
                    }
                }
                let entry = maven.entry(id).or_default();
                if group {
                    entry.0 = value.into();
                } else {
                    entry.1 = value.into();
                }
            }
        }
        let mut requires = Vec::new();
        for t in &a.tokens {
            match t.kind {
                SymbolKind::Package if kind == LanguageKind::Java && !t.protected => {
                    let root = t.text.split('.').take(3).collect::<Vec<_>>().join(".");
                    add(
                        &root,
                        t.span.start,
                        OrgOrProject,
                        "Java package root",
                        "package",
                    );
                }
                SymbolKind::StructTag => {
                    for c in TAG.captures_iter(&t.text) {
                        let m = c.get(1).unwrap();
                        add(
                            m.as_str(),
                            t.span.start + m.start(),
                            DomainEntity,
                            "Go struct tag",
                            "field",
                        );
                    }
                }
                SymbolKind::ClassDecl
                | SymbolKind::StructDecl
                | SymbolKind::InterfaceDecl
                | SymbolKind::EnumDecl
                | SymbolKind::FieldDecl
                | SymbolKind::MethodDecl
                | SymbolKind::FunctionDecl
                | SymbolKind::ConstantDecl
                | SymbolKind::IdentifierRef
                | SymbolKind::VariableDecl
                | SymbolKind::ParameterDecl
                | SymbolKind::TypeDecl
                | SymbolKind::SqlIdentifier
                | SymbolKind::ConfigKey
                    if !t.protected =>
                {
                    let role = match t.kind {
                        SymbolKind::ClassDecl
                        | SymbolKind::StructDecl
                        | SymbolKind::TypeDecl
                        | SymbolKind::EnumDecl
                        | SymbolKind::InterfaceDecl => "type",
                        SymbolKind::MethodDecl | SymbolKind::FunctionDecl => "function",
                        SymbolKind::ConfigKey => "configuration key",
                        SymbolKind::SqlIdentifier => "SQL identifier",
                        SymbolKind::FieldDecl => "field",
                        _ => "identifier",
                    };
                    if t.text
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    {
                        add(&t.text, t.span.start, UnknownTerm, role, role);
                    }
                }
                _ => {}
            }
        }
        if kind == LanguageKind::GoMod {
            let mut block = false;
            let mut pos = 0;
            let module = source
                .lines()
                .filter_map(|l| {
                    let mut it = l.split_whitespace();
                    if it.next() == Some("module") {
                        it.next()
                    } else {
                        None
                    }
                })
                .next()
                .unwrap_or("")
                .trim_matches('"');
            for line in source.split_inclusive('\n') {
                let code = line.split("//").next().unwrap_or("").trim();
                let mut parts = code.split_whitespace();
                let first = parts.next().unwrap_or("");
                let spec = match first {
                    "module" => {
                        let full = parts.next().unwrap_or("").trim_matches('"');
                        let root = full.split_once('/').map_or(full, |(host, path)| {
                            if host.contains('.') || host.starts_with('_') {
                                path
                            } else {
                                full
                            }
                        });
                        add(
                            root,
                            pos + line.find(full).unwrap_or(0) + full.len() - root.len(),
                            OrgOrProject,
                            "go.mod module",
                            "module",
                        );
                        None
                    }
                    ")" => {
                        block = false;
                        None
                    }
                    "require" => match parts.next() {
                        Some("(") => {
                            block = true;
                            None
                        }
                        x => x,
                    },
                    _ if block => Some(first),
                    _ => None,
                };
                if let Some(spec) = spec {
                    let s = spec.trim_matches('"');
                    let owner = module.rsplit_once('/').map(|(o, _)| o).unwrap_or(module);
                    if s.contains('/')
                        && !s.starts_with('_')
                        && !s.starts_with('.')
                        && !s.contains(".internal/")
                        && !(s == module || s.starts_with(&format!("{}/", owner)))
                    {
                        requires.push(s.to_owned());
                    }
                }
                pos += line.len();
            }
        }
        // Only accept regex anchors in executable syntax, not in comments or quoted examples.
        let code_at = |i: usize| {
            !a.comments
                .iter()
                .any(|c| c.span.start <= i && i < c.span.end)
                && !a
                    .strings
                    .iter()
                    .any(|s| s.span.start <= i && i < s.span.end)
        };
        if kind == LanguageKind::Sql {
            for c in SQL.captures_iter(&source) {
                let m = c.get(1).unwrap();
                if code_at(c.get(0).unwrap().start()) {
                    add(
                        m.as_str(),
                        m.start(),
                        DomainEntity,
                        "SQL relation",
                        "table or view",
                    );
                }
            }
        }
        self.maven.extend(
            maven
                .into_iter()
                .filter(|(id, (group, _))| {
                    !a.maven_parents.contains(id)
                        || lang::java::is_protected_maven_group(group, &strict)
                })
                .map(|(_, pair)| pair),
        );
        self.go_requires.extend(requires);
        self.owned_groups.extend(groups);
    }
}
pub fn discover(files: &[(PathBuf, String)], cfg: &Config) -> Discovery {
    let mut i = Index::default();
    for (path, src) in files {
        i.scan(path, src, cfg);
    }
    let mut dependencies = BTreeSet::new();
    if files.iter().any(|(p, _)| LanguageKind::from_path(p) == LanguageKind::Proto) {
        dependencies.extend(lang::proto::GENERATOR_WORDS.iter().map(|w| w.to_string()));
    }
    let mut imports = BTreeSet::new();
    for (g, a) in i.maven {
        // A coordinate is not proof of OSS provenance. Never grant broad trust to
        // property interpolation, private group roots, or sibling reactor modules.
        if (!g.is_empty()
            && (!g
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
                || i.owned_groups
                    .iter()
                    .any(|own| g == *own || g.starts_with(&format!("{}.", own)))
                || segments(&g).any(|(_, t)| {
                    i.terms
                        .get(&t)
                        .map_or(false, |f| f.category == Category::OrgOrProject)
                })))
            || !a
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            continue;
        }
        if !g.is_empty() {
            imports.insert(g.clone());
        }
        dependencies.extend(segments(&g).chain(segments(&a)).map(|(_, t)| t));
    }
    for name in i.python_requires {
        if !i.secret_words.contains(&name)
            && !segments(&name).any(|(_, s)| {
                i.terms
                    .get(&s)
                    .map_or(false, |f| f.category == Category::OrgOrProject)
            })
        {
            dependencies.insert(name.clone());
            dependencies.extend(segments(&name).map(|(_, s)| s));
            imports.insert(name.replace('-', "_"));
        }
    }
    for path in i.go_requires {
        if !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./-~".contains(&b))
            || i.internal_modules
                .iter()
                .any(|m| path == *m || path.starts_with(&format!("{}/", m)))
        {
            continue;
        }
        dependencies.extend(segments(&path).map(|(_, t)| t));
        imports.insert(path);
    }
    dependencies.retain(|t| {
        !i.secret_words.contains(t)
            && !cfg.force_anonymize_stems.contains(t)
            && !cfg.stem_glossary.contains_key(t)
            && !i
                .terms
                .get(t)
                .map_or(false, |f| f.category == Category::OrgOrProject)
    });
    let deps = dependencies;
    Discovery {
        findings: i
            .terms
            .into_iter()
            .filter(|(t, f)| {
                !i.secret_words.contains(t)
                    && !deps.contains(t)
                    && (f.category != Category::UnknownTerm
                        || !(wordlists::is_protected_word(t, &cfg.protected_words)
                            || mapper::is_extra_tech_protected(t)))
            })
            .map(|(_, f)| f)
            .collect(),
        dependencies: deps,
        imports,
        internal_modules: i.internal_modules,
    }
}

impl Discovery {
    /// Only project roots override the dictionary by default; domain evidence is advisory.
    pub(crate) fn effective_config(&self, base: &Config) -> Config {
        let mut c = base.clone();
        c.internal_go_modules = self.internal_modules.clone();
        c.protected_imports.extend(self.imports.iter().cloned());
        c.protected_words.extend(self.dependencies.iter().cloned());
        for f in &self.findings {
            if f.category == Category::OrgOrProject
                && !lang::wordlists::is_java_stdlib_or_keyword(&f.term)
                && !lang::wordlists::is_go_stdlib_or_keyword(&f.term)
            {
                c.force_anonymize_stems.insert(f.term.clone());
            }
        }
        c
    }
}
