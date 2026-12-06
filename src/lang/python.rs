//! Python syntax facts shared by discovery, mapping and slicing. Never import the code.
pub(crate) mod manifest;
pub(crate) mod modules;
pub(crate) mod schema;
mod vocabulary;
use crate::config::Config;
use crate::lang::LanguageAnalyzer;
use crate::types::{
    CommentSpan, ExtractedToken, FileAnalysis, ImportInfo, LanguageKind, Span, StringSpan,
    SymbolKind, Visibility,
};
use std::collections::BTreeSet;
use std::path::Path;
use tree_sitter::{Node, Parser, Tree};
pub(crate) use vocabulary::reserved;

pub struct PythonAnalyzer;
pub(crate) fn known_package(s: &str) -> bool {
    vocabulary::module(s)
}
pub(crate) fn tree(source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(tree_sitter_python::language()).ok()?;
    parser.parse(source, None)
}
pub(crate) fn visit(root: Node, mut f: impl FnMut(Node)) {
    let mut c = root.walk();
    loop {
        f(c.node());
        if c.goto_first_child() {
            continue;
        }
        while !c.goto_next_sibling() {
            if !c.goto_parent() {
                return;
            }
        }
    }
}
pub(crate) fn txt<'s>(source: &'s str, node: Node) -> &'s str {
    &source[node.byte_range()]
}
pub(crate) fn span(n: Node) -> Span {
    Span::new(n.start_byte(), n.end_byte())
}
pub(crate) fn enclosing<'a>(mut n: Node<'a>, kinds: &[&str]) -> Option<Node<'a>> {
    while let Some(p) = n.parent() {
        if kinds.contains(&p.kind()) {
            return Some(p);
        }
        n = p;
    }
    None
}
pub(crate) fn field_is(n: Node, key: &str) -> bool {
    n.parent().and_then(|p| p.child_by_field_name(key)) == Some(n)
}
pub(crate) fn protected_import(path: &str, cfg: &Config) -> bool {
    let root = path.split('.').next().unwrap_or("");
    !root.is_empty()
        && (vocabulary::module(root)
            || cfg.protected_imports.contains(root)
            || cfg.protected_imports.contains(path))
}

/// One import binding per imported name, including aliases and wildcard imports.
/// Source spans always identify the actual spelling (not a synthesized dotted path).
pub(crate) struct Import<'a> {
    pub from: Option<Node<'a>>,
    pub name: Node<'a>,
    pub alias: Option<Node<'a>>,
}
pub(crate) fn imports(n: Node) -> Vec<Import> {
    if !matches!(
        n.kind(),
        "import_statement" | "import_from_statement" | "future_import_statement"
    ) {
        return Vec::new();
    }
    let from = n.child_by_field_name("module_name");
    let mut result = Vec::new();
    let mut c = n.walk();
    for item in n.named_children(&mut c) {
        if Some(item) == from {
            continue;
        }
        let (name, alias) = match item.kind() {
            "aliased_import" => match item.child_by_field_name("name") {
                Some(v) => (v, item.child_by_field_name("alias")),
                None => continue,
            },
            "dotted_name" | "wildcard_import" => (item, None),
            _ => continue,
        };
        result.push(Import { from, name, alias });
    }
    result
}
pub(crate) fn name_path(source: &str, n: Node) -> String {
    txt(source, n)
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '\\')
        .collect()
}
pub(crate) fn string_body(n: Node) -> Option<Span> {
    if n.kind() != "string" {
        return None;
    }
    let first = n.named_child(0)?;
    let last = n.named_child(n.named_child_count().checked_sub(1)?)?;
    if first.kind() != "string_start" || last.kind() != "string_end" {
        return None;
    }
    Some(Span::new(first.end_byte(), last.start_byte()))
}
/// Literal text only: interpolation expressions (including nested f-strings) are visited as code.
pub(crate) fn literal_parts(n: Node) -> Vec<Span> {
    let body = match string_body(n) {
        Some(s) => s,
        None => return Vec::new(),
    };
    let mut at = body.start;
    let mut out = Vec::new();
    let mut c = n.walk();
    for p in n
        .named_children(&mut c)
        .filter(|p| p.kind() == "interpolation")
    {
        if at < p.start_byte() {
            out.push(Span::new(at, p.start_byte()));
        }
        at = p.end_byte();
    }
    if at < body.end {
        out.push(Span::new(at, body.end));
    }
    out
}
pub(crate) fn credential_key<'a>(mut value: Node, src: &'a str) -> Option<&'a str> {
    while let Some(p) = value.parent() {
        match p.kind() {
            "concatenated_string" | "parenthesized_expression" => value = p,
            "interpolation" if field_is(value, "expression") => value = p.parent()?,
            "binary_operator"
                if p.child_by_field_name("operator")
                    .map_or(false, |op| txt(src, op) == "+") =>
            {
                value = p
            }
            "boolean_operator" if field_is(value, "right") => value = p,
            "pair" if field_is(value, "value") => {
                let key = string_body(p.child_by_field_name("key")?)?;
                return Some(&src[key.start..key.end]);
            }
            "assignment" | "keyword_argument" | "default_parameter" | "typed_default_parameter" => {
                if !field_is(value, "value") && !field_is(value, "right") {
                    return None;
                }
                let key = p
                    .child_by_field_name("left")
                    .or_else(|| p.child_by_field_name("name"))?;
                return match key.kind() {
                    "identifier" => Some(txt(src, key)),
                    "attribute" => Some(txt(src, key.child_by_field_name("attribute")?)),
                    "subscript" => {
                        let s = string_body(key.child_by_field_name("subscript")?)?;
                        Some(&src[s.start..s.end])
                    }
                    _ => None,
                };
            }
            _ => return None,
        }
    }
    None
}
fn docstring(n: Node, source: &str) -> bool {
    let mut outer = n;
    while let Some(p) = outer.parent() {
        if matches!(p.kind(), "parenthesized_expression" | "concatenated_string") {
            outer = p;
        } else {
            break;
        }
    }
    let stmt = match outer.parent() {
        Some(p) if p.kind() == "expression_statement" => p,
        _ => return false,
    };
    let scope = match stmt.parent() {
        Some(p)
            if p.kind() == "module"
                || (p.kind() == "block"
                    && p.parent().map_or(false, |o| {
                        matches!(o.kind(), "function_definition" | "class_definition")
                    })) =>
        {
            p
        }
        _ => return false,
    };
    let mut c = scope.walk();
    let first = scope.named_children(&mut c).find(|s| s.kind() != "comment");
    // Bytes and f-strings aren't Python docstrings.
    if first != Some(stmt) {
        return false;
    }
    let mut pure = true;
    visit(outer, |p| {
        if p.kind() == "string_start" {
            let start = txt(source, p).to_ascii_lowercase();
            pure &= !start.contains('b') && !start.contains('f');
        }
    });
    pure
}
pub(crate) fn token_kind(n: Node, src: &str) -> SymbolKind {
    use SymbolKind::*;
    let p = match n.parent() {
        Some(p) => p,
        None => return IdentifierRef,
    };
    if field_is(n, "name") {
        match p.kind() {
            "class_definition" => return ClassDecl,
            "function_definition" => {
                return if enclosing(p, &["class_definition", "function_definition"])
                    .map_or(false, |v| v.kind() == "class_definition")
                {
                    MethodDecl
                } else {
                    FunctionDecl
                }
            }
            "default_parameter" | "typed_default_parameter" => return ParameterDecl,
            _ => (),
        }
    }
    if matches!(p.kind(), "parameters" | "lambda_parameters")
        || (p.kind() == "typed_parameter" && p.named_child(0) == Some(n))
        || (matches!(p.kind(), "list_splat_pattern" | "dictionary_splat_pattern")
            && enclosing(p, &["parameters", "lambda_parameters"]).is_some())
    {
        return ParameterDecl;
    }
    if p.kind() == "attribute"
        && field_is(n, "attribute")
        && field_is(p, "left")
        && p.child_by_field_name("object")
            .map_or(false, |o| matches!(txt(src, o), "self" | "cls"))
    {
        return FieldDecl;
    }
    let mut target = n;
    while let Some(parent) = target.parent() {
        if !matches!(
            parent.kind(),
            "pattern_list" | "tuple_pattern" | "list_pattern" | "list_splat_pattern"
        ) {
            break;
        }
        target = parent;
    }
    if target.parent().map_or(false, |q| {
        matches!(
            q.kind(),
            "assignment" | "for_statement" | "for_in_clause" | "named_expression"
        )
    }) && (field_is(target, "left") || field_is(target, "name"))
    {
        return match enclosing(
            target,
            &["class_definition", "function_definition", "lambda"],
        ) {
            Some(scope) if scope.kind() == "class_definition" => FieldDecl,
            None if txt(src, n).bytes().all(|b| !b.is_ascii_lowercase()) => ConstantDecl,
            _ => VariableDecl,
        };
    }
    if p.kind() == "decorator" {
        Annotation
    } else {
        IdentifierRef
    }
}

fn external_selector(n: Node, src: &str, bindings: &BTreeSet<&str>) -> bool {
    let mut node = match n.parent() {
        Some(p) if p.kind() == "attribute" && field_is(n, "attribute") => p,
        Some(p) if p.kind() == "keyword_argument" && field_is(n, "name") => match p
            .parent()
            .and_then(|x| x.parent())
            .and_then(|c| c.child_by_field_name("function"))
        {
            Some(f) => f,
            None => return false,
        },
        _ => return false,
    };
    loop {
        node = match node.kind() {
            "attribute" => match node.child_by_field_name("object") {
                Some(v) => v,
                None => return false,
            },
            "call" => match node.child_by_field_name("function") {
                Some(v) => v,
                None => return false,
            },
            "identifier" => return bindings.contains(txt(src, node)),
            _ => return false,
        };
    }
}
fn push_token(a: &mut FileAnalysis, src: &str, n: Node, kind: SymbolKind, protected: bool) {
    let name = txt(src, n);
    let t = ExtractedToken {
        text: name.to_owned(),
        span: span(n),
        kind,
        protected,
        visibility: if name.starts_with('_') {
            Visibility::Private
        } else {
            Visibility::Public
        },
    };
    if !protected
        && matches!(kind, SymbolKind::ParameterDecl | SymbolKind::VariableDecl)
        && enclosing(n, &["function_definition", "lambda"]).is_some()
    {
        a.local_symbols.push(t.clone());
    }
    a.tokens.push(t);
}
impl LanguageAnalyzer for PythonAnalyzer {
    fn kind(&self) -> LanguageKind {
        LanguageKind::Python
    }
    fn is_protected_import(&self, path: &str, cfg: &Config) -> bool {
        protected_import(path, cfg)
    }
    fn analyze(&self, src: &str, _path: &Path, cfg: &Config) -> FileAnalysis {
        let mut a = FileAnalysis {
            language: Some(LanguageKind::Python),
            ..Default::default()
        };
        let t = match tree(src) {
            Some(t) => t,
            None => return a,
        };
        a.python_syntax_valid = !t.root_node().has_error();
        let mut protected = BTreeSet::new();
        let mut external_bindings = BTreeSet::new();
        let mut schema_bases: BTreeSet<&str> =
            ["BaseModel", "BaseSettings", "DeclarativeBase", "SQLModel"]
                .into_iter()
                .collect();
        visit(t.root_node(), |n| {
            let mut seen = BTreeSet::new();
            for i in imports(n) {
                let base = i.from.unwrap_or(i.name);
                let path = name_path(src, base);
                let ext = n.kind() == "future_import_statement" || protected_import(&path, cfg);
                if seen.insert(span(base)) {
                    a.imports.push(ImportInfo {
                        raw_path: path,
                        span: span(base),
                        is_external_protected: ext,
                        alias: if i.from.is_none() {
                            i.alias.map(|p| txt(src, p).to_owned())
                        } else {
                            None
                        },
                    });
                }
                if i.from.is_some() {
                    a.imports.push(ImportInfo {
                        raw_path: name_path(src, i.name),
                        span: span(i.name),
                        is_external_protected: ext,
                        alias: i.alias.map(|p| txt(src, p).into()),
                    });
                }
                if ext {
                    let bound = i
                        .alias
                        .map(|p| txt(src, p))
                        .unwrap_or_else(|| txt(src, i.name).split('.').next().unwrap_or(""));
                    if schema_bases.contains(txt(src, i.name)) {
                        schema_bases.insert(bound);
                    }
                    external_bindings.insert(bound);
                    for part in [Some(base), Some(i.name), i.alias].into_iter().flatten() {
                        visit(part, |p| {
                            if p.kind() == "identifier" {
                                protected.insert(txt(src, p).to_owned());
                            }
                        });
                    }
                }
            }
        });
        visit(t.root_node(), |n| {
            let v = txt(src, n);
            match n.kind() {
                "comment" => {
                    a.comments.push(CommentSpan {
                        span: span(n),
                        is_block: false,
                        is_doc: false,
                        has_non_ascii: !v.is_ascii(),
                    });
                    if (n.start_byte() == 0 && v.starts_with("#!"))
                        || (n.start_position().row < 2
                            && (v.contains("coding:") || v.contains("coding=")))
                    {
                        push_token(&mut a, src, n, SymbolKind::Comment, true);
                    }
                }
                "string" => {
                    let raw = n
                        .named_child(0)
                        .map_or(false, |p| txt(src, p).to_ascii_lowercase().contains('r'));
                    a.strings.push(StringSpan {
                        span: span(n),
                        is_raw: raw,
                        is_struct_tag: false,
                        has_non_ascii: !v.is_ascii(),
                    });
                    a.python_literal_parts
                        .extend(literal_parts(n).into_iter().map(|s| (s, raw)));
                    if docstring(n, src) {
                        a.comments.push(CommentSpan {
                            span: span(n),
                            is_block: true,
                            is_doc: true,
                            has_non_ascii: !v.is_ascii(),
                        });
                    }
                    if let Some(body) = string_body(n) {
                        let val = &src[body.start..body.end];
                        if !val.is_empty()
                            && val.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            let table = n.parent().map_or(false, |p| {
                                p.kind() == "assignment"
                                    && p.child_by_field_name("left")
                                        .map_or(false, |x| txt(src, x) == "__tablename__")
                            });
                            let column = n
                                .parent()
                                .filter(|p| {
                                    p.kind() == "argument_list" && p.named_child(0) == Some(n)
                                })
                                .and_then(|p| p.parent())
                                .and_then(|c| c.child_by_field_name("function"))
                                .map_or(false, |v| {
                                    matches!(
                                        txt(src, v).rsplit('.').next(),
                                        Some("Table" | "Column" | "mapped_column")
                                    )
                                });
                            if table || column {
                                a.structural_spans.push(("Python schema name".into(), body));
                            }
                        }
                    }
                }
                "identifier" => {
                    let kind = token_kind(n, src);
                    let imported = protected.contains(v) || reserved(v);
                    let protect = imported || external_selector(n, src, &external_bindings);
                    if kind == SymbolKind::FieldDecl
                        && n.parent().map_or(false, |p| p.kind() == "assignment")
                    {
                        if let Some(class) =
                            enclosing(n, &["class_definition", "function_definition"])
                        {
                            let base = class
                                .child_by_field_name("superclasses")
                                .map(|x| txt(src, x))
                                .unwrap_or("");
                            let rhs = n
                                .parent()
                                .and_then(|p| p.child_by_field_name("right"))
                                .map(|x| txt(src, x))
                                .unwrap_or("");
                            if class.kind() == "class_definition"
                                && (base
                                    .split(|c: char| !c.is_alphanumeric())
                                    .any(|x| schema_bases.contains(x))
                                    || n.parent()
                                        .and_then(|p| p.child_by_field_name("type"))
                                        .map_or(false, |ty| {
                                            txt(src, ty)
                                                .split(|ch: char| !ch.is_alphanumeric())
                                                .any(|x| x == "Mapped")
                                        })
                                    || ["Column(", "mapped_column(", "Field("]
                                        .iter()
                                        .any(|s| rhs.contains(s)))
                                && !protect
                            {
                                a.structural_spans
                                    .push(("Python schema field".into(), span(n)));
                            }
                        }
                    }
                    if imported {
                        a.protected_identifiers.insert(v.into());
                    }
                    push_token(&mut a, src, n, kind, protect);
                }
                // Prefixes, escape spellings & conversion flags are syntax, not vocabulary.
                "string_start" | "string_end" | "escape_sequence" | "type_conversion" => {
                    push_token(&mut a, src, n, SymbolKind::StringLiteral, true)
                }
                _ if n.child_count() == 0 && reserved(v) => {
                    a.protected_identifiers.insert(v.into());
                    push_token(&mut a, src, n, SymbolKind::IdentifierRef, true);
                }
                _ => (),
            }
        });
        a.protected_identifiers.extend(protected);
        a
    }
}
