//! Java language analyzer (`.java`) backed by `tree-sitter-java`:
//! extracts packages, internal vs protected imports, primary public type & constructors,
//! annotations, identifiers/types, fields/methods/variables, comments (line, block, Javadoc),
//! string literals & multiline text blocks (`"""..."""`), local symbols, and candidate stems.

use crate::config::Config;
use crate::lang::{
    collect_candidate_stems, looks_like_secret_or_infra_literal, wordlists, LanguageAnalyzer,
};
use crate::types::{
    CommentSpan, ExtractedToken, FileAnalysis, ImportInfo, LanguageKind, Span, StringSpan,
    SymbolKind, Visibility,
};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use tree_sitter::{Node, Parser};

/// Structural header shared by the definition index and the slice resolver. Build
/// names from identifier nodes, not the intervening spaces, dots or comments.
#[derive(Default)]
pub(crate) struct Header {
    pub package: Option<String>,
    pub imports: Vec<(String, bool)>, // canonical path (including .*), static
    pub types: Vec<String>,           // top-level declarations, including non-public types
}

pub(crate) fn dotted(n: Node, source: &str) -> String {
    let mut parts = Vec::new();
    let mut c = n.walk();
    loop {
        let node = c.node();
        if matches!(node.kind(), "identifier" | "type_identifier") {
            parts.push(&source[node.byte_range()]);
        }
        if !matches!(
            node.kind(),
            "type_arguments" | "annotation" | "marker_annotation"
        ) && c.goto_first_child()
        {
            continue;
        }
        while !c.goto_next_sibling() {
            if !c.goto_parent() {
                return parts.join(".");
            }
        }
    }
}

pub(crate) fn header(root: Node, source: &str) -> Header {
    let mut h = Header::default();
    let mut cursor = root.walk();
    for n in root.named_children(&mut cursor) {
        let mut c = n.walk();
        match n.kind() {
            "package_declaration" => {
                h.package = n.named_children(&mut c)
                    .find(|p| matches!(p.kind(), "identifier" | "scoped_identifier"))
                    .map(|p| dotted(p, source));
            }
            "import_declaration" => {
                let mut path = dotted(n, source);
                if n.named_children(&mut c).any(|p| p.kind() == "asterisk") {
                    path.push_str(".*");
                }
                h.imports.push((path, n.children(&mut c).any(|p| p.kind() == "static")));
            }
            "class_declaration" | "interface_declaration" | "enum_declaration"
                | "record_declaration" | "annotation_type_declaration" => {
                if let Some(name) = n.child_by_field_name("name") {
                    h.types.push(source[name.byte_range()].to_owned());
                }
            }
            _ => {}
        }
    }
    h
}

/// Source references without imports. These are AST names, never matches in
/// prose, literals or comments. Type arguments and annotations have their own
/// dependencies; they are not components of their enclosing qualified name.
pub(crate) fn referenced_types<'t>(
    root: Node<'t>,
    source: &str,
    mut expression: impl FnMut(Node<'t>, String),
) -> BTreeSet<String> {
    let mut types = BTreeSet::new();
    let mut selectors = Vec::new();
    let mut values = std::collections::BTreeMap::<&str, Vec<Span>>::new();
    let mut c = root.walk();
    loop {
        let n = c.node();
        match n.kind() {
            "scoped_type_identifier" if !n.parent().map_or(false, |p| p.kind() == n.kind()) => {
                types.insert(dotted(n, source));
            }
            "marker_annotation" | "annotation" => {
                if let Some(name) = n.child_by_field_name("name") {
                    if name.kind() == "scoped_identifier" {
                        types.insert(dotted(name, source));
                    }
                }
            }
            "field_access" if !n.parent().map_or(false, |p| p.kind() == "field_access") => {
                // Fully qualified static receiver, e.g. model.Price.current().
                let mut parts = Vec::new();
                let mut node = n;
                while let (Some(object), Some(field)) = (
                    node.child_by_field_name("object"),
                    node.child_by_field_name("field"),
                ) {
                    parts.push(&source[field.byte_range()]);
                    node = object;
                }
                if node.kind() == "identifier" {
                    let root = &source[node.byte_range()];
                    parts.push(root);
                    parts.reverse();
                    // A bare value such as 'return pkg.Type.VALUE' can only
                    // use a type as a prefix. A method receiver/reference can
                    // itself be the whole type, as in pkg.Type.valueOf().
                    let receiver = n.parent().map_or(false, |p| {
                        (p.kind() == "method_invocation"
                            && p.child_by_field_name("object") == Some(n))
                            || (p.kind() == "method_reference" && p.named_child(0) == Some(n))
                    });
                    if !receiver {
                        parts.pop();
                    }
                    if parts.len() > 1 {
                        selectors.push((root, node, parts.join(".")));
                    }
                }
            }
            "variable_declarator"
            | "formal_parameter"
            | "catch_formal_parameter"
            | "enhanced_for_statement"
            | "resource" => {
                if let Some(name) = n.child_by_field_name("name") {
                    let mut scope = Some(n);
                    while let Some(s) = scope {
                        let field_scope = matches!(
                            s.kind(),
                            "class_body" | "enum_body" | "interface_body" | "record_declaration"
                        );
                        if field_scope
                            || matches!(
                                s.kind(),
                                "block"
                                    | "constructor_body"
                                    | "method_declaration"
                                    | "constructor_declaration"
                                    | "lambda_expression"
                                    | "catch_clause"
                                    | "for_statement"
                                    | "enhanced_for_statement"
                                    | "try_with_resources_statement"
                            )
                        {
                            let start = if field_scope {
                                s.start_byte()
                            } else {
                                name.start_byte()
                            };
                            values
                                .entry(&source[name.byte_range()])
                                .or_default()
                                .push(Span::new(start, s.end_byte()));
                            break;
                        }
                        scope = s.parent();
                    }
                }
            }
            "lambda_expression" => {
                if let Some(args) = n.child_by_field_name("parameters") {
                    let mut add = |name: Node| {
                        values
                            .entry(&source[name.byte_range()])
                            .or_default()
                            .push(node_span(n))
                    };
                    if args.kind() == "identifier" {
                        add(args);
                    } else if args.kind() == "inferred_parameters" {
                        let mut c = args.walk();
                        for arg in args
                            .named_children(&mut c)
                            .filter(|n| n.kind() == "identifier")
                        {
                            add(arg);
                        }
                    }
                }
            }
            _ => {}
        }
        if c.goto_first_child() {
            continue;
        }
        while !c.goto_next_sibling() {
            if !c.goto_parent() {
                // A root bound to a local/field is a value, not a package. A
                // same-spelled parameter in a different method is irrelevant.
                for (root, at, path) in selectors {
                    if !values.get(root).map_or(false, |v| {
                        v.iter()
                            .any(|s| s.start <= at.start_byte() && at.start_byte() < s.end)
                    }) {
                        // Still ambiguous until the repository's superclass fields are known.
                        expression(at, path);
                    }
                }
                return types;
            }
        }
    }
}

/// Collect exact byte spans of Java member-access selector identifiers that CANNOT reference a
/// local variable or formal parameter (so L3 local-variable obfuscation never renames them):
/// - `field_access` right-hand `field` (`a.zorbix`, `this.zorbix`, `super.zorbix`, `a.b.zorbix`)
/// - `method_invocation` `name` when an explicit `object` receiver is present and is not `this`
///   (`a.foo()`, `super.foo()`, `getA().foo()`)
/// - `method_reference` right-hand method identifier (`A::foo`, `a::foo`)
/// - `scoped_identifier` right-hand `name` (`pkg.sub.Type`)
pub fn collect_java_member_selector_spans(source: &str) -> BTreeSet<Span> {
    let mut spans = BTreeSet::new();
    let mut parser = Parser::new();
    if parser.set_language(tree_sitter_java::language()).is_err() {
        return spans;
    }
    let tree = match parser.parse(source, None) {
        Some(t) => t,
        None => return spans,
    };

    // Bound local substitutions to their lexical declaration/body. A bare identifier
    // in a different method may denote an inherited field with the very same spelling.
    let mut bindings = std::collections::BTreeMap::<&str, Vec<Span>>::new();
    let mut idents = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "identifier" {
            let name = node_text(node, source);
            idents.push((name, node_span(node)));
            if let Some(p) = node.parent() {
                let parameter = matches!(p.kind(), "formal_parameter" | "spread_parameter");
                let variable = p.kind() == "variable_declarator"
                    && p.parent()
                        .map_or(false, |d| d.kind() == "local_variable_declaration");
                if (parameter || variable) && p.child_by_field_name("name") == Some(node) {
                    let mut scope = p.parent();
                    while let Some(n) = scope {
                        if matches!(
                            n.kind(),
                            "method_declaration"
                                | "constructor_declaration"
                                | "lambda_expression"
                                | "for_statement"
                                | "enhanced_for_statement"
                                | "catch_clause"
                        ) || (!parameter && n.kind() == "block")
                        {
                            bindings
                                .entry(name)
                                .or_default()
                                .push(Span::new(node.start_byte(), n.end_byte()));
                            break;
                        }
                        scope = n.parent();
                    }
                }
            }
        }
        match node.kind() {
            "field_access" => {
                if let Some(field) = node.child_by_field_name("field") {
                    spans.insert(node_span(field));
                }
            }
            "method_invocation" => {
                if node.child_by_field_name("object").is_some() {
                    if let Some(name) = node.child_by_field_name("name") {
                        spans.insert(node_span(name));
                    }
                }
            }
            "method_reference" => {
                let mut seen_colon = false;
                let mut cursor = node.walk();
                for ch in node.children(&mut cursor) {
                    if ch.kind() == "::" {
                        seen_colon = true;
                    } else if seen_colon && ch.kind() == "identifier" {
                        spans.insert(node_span(ch));
                    }
                }
            }
            "scoped_identifier" => {
                if let Some(name) = node.child_by_field_name("name") {
                    spans.insert(node_span(name));
                }
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }

    for (name, span) in idents {
        if let Some(scopes) = bindings.get(name) {
            if !scopes
                .iter()
                .any(|s| span.start >= s.start && span.end <= s.end)
            {
                spans.insert(span);
            }
        }
    }
    spans
}

/// Java source analyzer backed by `tree-sitter-java`.
#[derive(Debug, Default, Clone, Copy)]
pub struct JavaAnalyzer;

impl LanguageAnalyzer for JavaAnalyzer {
    fn kind(&self) -> LanguageKind {
        LanguageKind::Java
    }

    fn analyze(&self, source: &str, rel_path: &Path, config: &Config) -> FileAnalysis {
        analyze_java(source, rel_path, config)
    }

    fn is_protected_import(&self, import_path: &str, config: &Config) -> bool {
        is_protected_java_import(import_path, config)
    }
}

/// Only trusted public groups may supply dependency evidence from Maven parents.
pub(crate) fn is_protected_maven_group(group_id: &str, config: &Config) -> bool {
    let g = group_id.trim();
    if is_protected_java_import(&format!("{}.X", g), config) {
        return true;
    }
    const EXTRA_GROUPS: &[&str] = &[
        "org.postgresql",
        "org.projectlombok",
        "org.apache",
        "org.springframework",
        "org.mybatis",
        "org.flywaydb",
        "org.liquibase",
        "org.junit",
        "org.slf4j",
        "ch.qos.logback",
        "com.fasterxml",
        "com.google",
        "com.h2database",
        "com.zaxxer",
        "com.mysql",
        "mysql",
        "junit",
        "io.netty",
        "io.micrometer",
        "io.swagger",
        "javax",
        "jakarta",
    ];
    EXTRA_GROUPS
        .iter()
        .any(|pre| g == *pre || g.starts_with(&format!("{}.", pre)))
}

/// Returns true for JDK or protected third-party package prefixes.
pub fn is_protected_java_import(import_path: &str, config: &Config) -> bool {
    let mut p = import_path.trim();
    if let Some(rest) = p.strip_prefix("static ") {
        p = rest.trim();
    }
    if p.is_empty() {
        return true;
    }

    const PROTECTED_PREFIXES: &[&str] = &[
        "java.",
        "javax.",
        "jakarta.",
        "org.springframework.",
        "org.apache.ibatis.",
        "org.mybatis.",
        "org.slf4j.",
        "ch.qos.logback.",
        "org.apache.logging.",
        "org.apache.commons.",
        "org.apache.http.",
        "com.fasterxml.jackson.",
        "com.google.",
        "org.junit.",
        "org.mockito.",
        "org.assertj.",
        "org.hamcrest.",
        "lombok.",
        "io.swagger.",
        "io.micrometer.",
        "io.opentelemetry.",
        "io.netty.",
        "io.jsonwebtoken.",
        "org.hibernate.",
        "org.postgresql.",
        "com.mysql.",
        "com.zaxxer.hikari.",
        "org.flywaydb.",
        "liquibase.",
        "reactor.",
        "okhttp3.",
        "retrofit2.",
        "redis.clients.",
        "org.aspectj.",
        "org.mapstruct.",
        "net.bytebuddy.",
        "org.yaml.",
        "org.json.",
        "org.jetbrains.",
        "org.bouncycastle.",
        "com.squareup.",
    ];
    if PROTECTED_PREFIXES
        .iter()
        .any(|pre| p.starts_with(pre) || p == pre.trim_end_matches('.'))
    {
        return true;
    }

    config.protected_imports.iter().any(|pre| {
        let clean = pre.trim().trim_end_matches(".*").trim_end_matches('.');
        !clean.is_empty() && (p == clean || p.starts_with(&format!("{}.", clean)))
    })
}

fn analyze_java(source: &str, rel_path: &Path, config: &Config) -> FileAnalysis {
    let mut analysis = FileAnalysis {
        language: Some(LanguageKind::Java),
        ..FileAnalysis::default()
    };

    let mut parser = Parser::new();
    if parser.set_language(tree_sitter_java::language()).is_err() {
        return analysis;
    }
    let tree = match parser.parse(source, None) {
        Some(t) => t,
        None => return analysis,
    };

    let root = tree.root_node();

    // Pass 1: Collect package declaration and all imports first so `protected_identifiers`
    // is fully populated before walking declarations and references.
    let mut protected_idents_lower: HashSet<String> = HashSet::new();
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "package_declaration" => {
                extract_package_declaration(
                    child,
                    source,
                    config,
                    &protected_idents_lower,
                    &mut analysis,
                );
            }
            "import_declaration" => {
                extract_import_declaration(
                    child,
                    source,
                    config,
                    &mut protected_idents_lower,
                    &mut analysis,
                );
            }
            _ => {}
        }
    }

    // Pass 2: Full recursive AST walk for comments, strings, annotations, types,
    // constructors, methods, fields, variables, parameters, and references.
    let expected_type_from_filename = rel_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.to_string());

    let mut ctx = JavaWalkCtx {
        source,
        config,
        protected_idents_lower: &protected_idents_lower,
        expected_type_from_filename: expected_type_from_filename.as_deref(),
        analysis: &mut analysis,
        handled_spans: HashSet::new(),
    };
    walk_java_node(root, true, &mut ctx);

    // Sort spans deterministically by start offset.
    analysis.tokens.sort_by_key(|t| (t.span.start, t.span.end));
    analysis
        .comments
        .sort_by_key(|c| (c.span.start, c.span.end));
    analysis.strings.sort_by_key(|s| (s.span.start, s.span.end));
    analysis
        .local_symbols
        .sort_by_key(|t| (t.span.start, t.span.end));

    analysis
}

fn node_text<'a>(node: Node, source: &'a str) -> &'a str {
    let start = node.start_byte();
    let end = node.end_byte();
    if start <= end && end <= source.len() {
        &source[start..end]
    } else {
        ""
    }
}

fn node_span(node: Node) -> Span {
    Span::new(node.start_byte(), node.end_byte())
}

fn extract_package_declaration(
    node: Node,
    source: &str,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "scoped_identifier" || child.kind() == "identifier" {
            let pkg = node_text(child, source).trim().to_string();
            let span = node_span(child);
            let protected = is_protected_java_import(&pkg, config);
            analysis.package_name = Some(pkg.clone());
            analysis.tokens.push(ExtractedToken {
                span,
                text: pkg.clone(),
                kind: SymbolKind::Package,
                visibility: Visibility::Public,
                protected,
            });
            if !protected {
                collect_candidate_stems(
                    &pkg,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }
            break;
        }
    }
}

fn extract_import_declaration(
    node: Node,
    source: &str,
    config: &Config,
    protected_idents_lower: &mut HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let mut path_node: Option<Node> = None;
    let mut asterisk_node: Option<Node> = None;

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "scoped_identifier" | "identifier" => {
                path_node = Some(child);
            }
            "asterisk" => {
                asterisk_node = Some(child);
            }
            _ => {}
        }
    }

    let pnode = match path_node {
        Some(n) => n,
        None => return,
    };

    let start = pnode.start_byte();
    let end = asterisk_node.map_or(pnode.end_byte(), |a| a.end_byte());
    let span = Span::new(start, end);
    let raw_path = source.get(start..end).unwrap_or("").trim().to_string();

    let is_external_protected = is_protected_java_import(&raw_path, config);

    if is_external_protected {
        // Record the imported simple class or static member name in `protected_identifiers`.
        let trimmed_star = raw_path.trim_end_matches(".*");
        if !raw_path.ends_with(".*") {
            if let Some(simple) = trimmed_star.rsplit('.').next() {
                if !simple.is_empty() && simple != "*" {
                    analysis.protected_identifiers.insert(simple.to_string());
                    protected_idents_lower.insert(simple.to_ascii_lowercase());
                }
            }
        }
        // Also record external package segments as protected lowercase tokens for this file.
        for seg in trimmed_star.split('.') {
            if !seg.is_empty() && seg != "*" {
                protected_idents_lower.insert(seg.to_ascii_lowercase());
            }
        }
    } else {
        collect_candidate_stems(
            &raw_path,
            config,
            protected_idents_lower,
            &mut analysis.candidate_stems,
        );
    }

    analysis.imports.push(ImportInfo {
        raw_path: raw_path.clone(),
        span,
        is_external_protected,
        alias: None,
    });
    analysis.tokens.push(ExtractedToken {
        span,
        text: raw_path,
        kind: SymbolKind::Import,
        visibility: Visibility::Public,
        protected: is_external_protected,
    });
}

/// Record only the relevant named argument (or its shorthand), never arbitrary annotation strings.
fn record_annotation_values(node:Node,signal:&str,ctx:&mut JavaWalkCtx<'_>) {
    match node.kind() {
        "annotation_argument_list"|"element_value_array_initializer"=>{
            let mut cursor=node.walk();
            for child in node.named_children(&mut cursor){record_annotation_values(child,signal,ctx);}
        }
        "element_value_pair"=>{
            if let (Some(k),Some(v))=(node.child_by_field_name("key"),node.child_by_field_name("value")){
                let key=node_text(k,ctx.source);
                if (signal=="REST resource path" && matches!(key,"path"|"value"))
                    || (signal=="Java table annotation" && key=="name"){
                    record_annotation_values(v,signal,ctx);
                }
            }
        }
        "string_literal" if node.end_byte()>node.start_byte()+1=>{
            ctx.analysis.structural_spans.push((signal.into(),Span::new(node.start_byte()+1,node.end_byte()-1)));
        }
        _=>{}
    }
}

struct JavaWalkCtx<'a> {
    source: &'a str,
    config: &'a Config,
    protected_idents_lower: &'a HashSet<String>,
    expected_type_from_filename: Option<&'a str>,
    analysis: &'a mut FileAnalysis,
    handled_spans: HashSet<Span>,
}

impl<'a> JavaWalkCtx<'a> {
    fn is_protected_symbol(&self, text: &str) -> bool {
        if self.analysis.protected_identifiers.contains(text) {
            return true;
        }
        let lower = text.to_ascii_lowercase();
        wordlists::is_java_stdlib_or_keyword(&lower) || self.config.protected_words.contains(&lower)
    }

    fn emit_token(
        &mut self,
        span: Span,
        text: &str,
        kind: SymbolKind,
        visibility: Visibility,
        protected: bool,
    ) {
        if span.is_empty() || !self.handled_spans.insert(span) {
            return;
        }
        let tok = ExtractedToken {
            span,
            text: text.to_string(),
            kind,
            visibility,
            protected,
        };
        if !protected
            && matches!(
                kind,
                SymbolKind::FieldDecl
                    | SymbolKind::MethodDecl
                    | SymbolKind::VariableDecl
                    | SymbolKind::ParameterDecl
                    | SymbolKind::ConstantDecl
                    | SymbolKind::ClassDecl
            )
            && visibility == Visibility::Private
        {
            self.analysis.local_symbols.push(tok.clone());
        }
        if !protected && !matches!(kind, SymbolKind::Comment | SymbolKind::StringLiteral) {
            collect_candidate_stems(
                text,
                self.config,
                self.protected_idents_lower,
                &mut self.analysis.candidate_stems,
            );
        }
        self.analysis.tokens.push(tok);
    }
}

fn extract_java_modifiers(node: Node, source: &str) -> (Visibility, bool, bool) {
    let mut visibility = Visibility::Internal;
    let mut is_static = false;
    let mut is_final = false;

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "modifiers" {
            let mut mcursor = child.walk();
            for m in child.children(&mut mcursor) {
                match node_text(m, source) {
                    "public" => visibility = Visibility::Public,
                    "protected" => visibility = Visibility::Protected,
                    "private" => visibility = Visibility::Private,
                    "static" => is_static = true,
                    "final" => is_final = true,
                    _ => {}
                }
            }
        }
    }
    (visibility, is_static, is_final)
}

pub(crate) fn is_standard_java_object_method(name: &str) -> bool {
    matches!(
        name,
        "main" | "toString" | "equals" | "hashCode" | "compareTo" | "clone" | "close" | "run"
            | "call" | "iterator" | "valueOf" | "values" | "name" | "ordinal" | "finalize"
            | "getClass" | "notify" | "notifyAll" | "wait"
            | "afterPropertiesSet" | "setApplicationContext" | "postProcessBeforeInitialization"
            | "postProcessAfterInitialization" | "destroy" | "handleRequest"
    )
}

fn walk_java_node(node: Node, is_top_level: bool, ctx: &mut JavaWalkCtx) {
    let kind = node.kind();

    // Skip package & import subtrees (already extracted in Pass 1).
    if kind == "package_declaration" || kind == "import_declaration" {
        return;
    }

    // Comments
    if kind == "line_comment" || kind == "block_comment" {
        let text = node_text(node, ctx.source);
        let span = node_span(node);
        let is_block = kind == "block_comment";
        let is_doc = is_block && text.starts_with("/**");
        let has_non_ascii = !text.is_ascii();
        ctx.analysis.comments.push(CommentSpan {
            span,
            is_block,
            is_doc,
            has_non_ascii,
        });
        ctx.emit_token(span, text, SymbolKind::Comment, Visibility::Unknown, false);
        return;
    }

    // String literals and multiline Java text blocks (`"""..."""`)
    if kind == "string_literal" || kind == "text_block" {
        let text = node_text(node, ctx.source);
        let span = node_span(node);
        let is_raw = kind == "text_block" || text.starts_with("\"\"\"");
        let has_non_ascii = !text.is_ascii();
        ctx.analysis.strings.push(StringSpan {
            span,
            is_raw,
            is_struct_tag: false,
            has_non_ascii,
        });
        ctx.emit_token(
            span,
            text,
            SymbolKind::StringLiteral,
            Visibility::Unknown,
            false,
        );
        // Extract candidate stems from safe SQL/route/table string literals (not secrets/URLs).
        let inner = if is_raw {
            text.trim_start_matches("\"\"\"").trim_end_matches("\"\"\"")
        } else {
            text.trim_start_matches('"').trim_end_matches('"')
        };
        if !looks_like_secret_or_infra_literal(inner) {
            collect_candidate_stems(
                inner,
                ctx.config,
                ctx.protected_idents_lower,
                &mut ctx.analysis.candidate_stems,
            );
        }
        return;
    }

    // Annotations (`@RestController`, `@RequestMapping("/api/v1/payroll")`, `@Table(...)`)
    if kind == "marker_annotation" || kind == "annotation" {
        if let Some(name_node) = node.child_by_field_name("name") {
            let text = node_text(name_node, ctx.source);
            let span = node_span(name_node);
            let simple = text.rsplit('.').next().unwrap_or(text);
            let protected =
                ctx.is_protected_symbol(simple) || is_protected_java_import(text, ctx.config);
            ctx.emit_token(
                span,
                text,
                SymbolKind::Annotation,
                Visibility::Public,
                protected,
            );
            if let Some(args)=node.child_by_field_name("arguments") {
                let signal=match simple {
                    "Entity"|"Table"=>Some("Java table annotation"),
                    "RequestMapping"|"GetMapping"|"PostMapping"|"PutMapping"|"PatchMapping"|"DeleteMapping"=>Some("REST resource path"),
                    _=>None,
                };
                if let Some(signal)=signal {
                    record_annotation_values(args,signal,ctx);
                }
            }
            // Mark child identifiers of scoped annotation name as handled so we don't duplicate.
            mark_descendants_handled(name_node, &mut ctx.handled_spans);
        }
        // Still recurse into annotation arguments so `@Table("t_payroll_record")` strings are extracted!
        if let Some(args) = node.child_by_field_name("arguments") {
            walk_java_node(args, false, ctx);
        }
        return;
    }

    // Type declarations
    if matches!(
        kind,
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    ) {
        let (vis, _, _) = extract_java_modifiers(node, ctx.source);
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, ctx.source);
            let sym_kind = match kind {
                "class_declaration" => SymbolKind::ClassDecl,
                "interface_declaration" => SymbolKind::InterfaceDecl,
                "enum_declaration" => SymbolKind::EnumDecl,
                _ => SymbolKind::TypeDecl,
            };
            if is_top_level && vis == Visibility::Public {
                let should_set = ctx.analysis.public_type_name.is_none()
                    || ctx.expected_type_from_filename == Some(name);
                if should_set {
                    ctx.analysis.public_type_name = Some(name.to_string());
                }
            }
            let protected = ctx.is_protected_symbol(name);
            ctx.emit_token(node_span(name_node), name, sym_kind, vis, protected);
        }
    } else if kind == "constructor_declaration" {
        let (vis, _, _) = extract_java_modifiers(node, ctx.source);
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, ctx.source);
            let protected = ctx.is_protected_symbol(name);
            ctx.emit_token(
                node_span(name_node),
                name,
                SymbolKind::ConstructorDecl,
                vis,
                protected,
            );
        }
    } else if kind == "method_declaration" {
        let (vis, _, _) = extract_java_modifiers(node, ctx.source);
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, ctx.source);
            let protected = is_standard_java_object_method(name) || ctx.is_protected_symbol(name);
            ctx.emit_token(
                node_span(name_node),
                name,
                SymbolKind::MethodDecl,
                vis,
                protected,
            );
        }
    } else if kind == "field_declaration" || kind == "constant_declaration" {
        let (vis, is_static, is_final) = extract_java_modifiers(node, ctx.source);
        let sym_kind = if kind == "constant_declaration" || (is_static && is_final) {
            SymbolKind::ConstantDecl
        } else {
            SymbolKind::FieldDecl
        };
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() == "variable_declarator" {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, ctx.source);
                    let protected = ctx.is_protected_symbol(name);
                    ctx.emit_token(node_span(name_node), name, sym_kind, vis, protected);
                }
            }
        }
    } else if kind == "local_variable_declaration" {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() == "variable_declarator" {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, ctx.source);
                    let protected = ctx.is_protected_symbol(name);
                    ctx.emit_token(
                        node_span(name_node),
                        name,
                        SymbolKind::VariableDecl,
                        Visibility::Private,
                        protected,
                    );
                }
            }
        }
    } else if kind == "formal_parameter" || kind == "spread_parameter" {
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, ctx.source);
            let protected = ctx.is_protected_symbol(name);
            ctx.emit_token(
                node_span(name_node),
                name,
                SymbolKind::ParameterDecl,
                Visibility::Private,
                protected,
            );
        }
    } else if kind == "enum_constant" {
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, ctx.source);
            let protected = ctx.is_protected_symbol(name);
            ctx.emit_token(
                node_span(name_node),
                name,
                SymbolKind::ConstantDecl,
                Visibility::Public,
                protected,
            );
        }
    } else if kind == "field_access" {
        // `field_access` (`a.zorbix`, `this.zorbix`, `BigDecimal.ZERO`) accesses a member field,
        // NEVER a local variable or parameter. Mark the `field` selector with `Visibility::Public`
        // (distinct from bare local/unqualified `IdentifierRef` which has `Visibility::Unknown`),
        // and mark both qualifier and field `protected = true` when accessing an imported external class.
        let obj_is_protected_ext = node
            .child_by_field_name("object")
            .map_or(false, |obj_node| {
                obj_node.kind() == "identifier"
                    && ctx
                        .analysis
                        .protected_identifiers
                        .contains(node_text(obj_node, ctx.source))
            });
        if obj_is_protected_ext {
            if let Some(obj_node) = node.child_by_field_name("object") {
                ctx.emit_token(
                    node_span(obj_node),
                    node_text(obj_node, ctx.source),
                    SymbolKind::IdentifierRef,
                    Visibility::Public,
                    true,
                );
            }
        }
        if let Some(field_node) = node.child_by_field_name("field") {
            let field_text = node_text(field_node, ctx.source);
            let field_protected = obj_is_protected_ext || ctx.is_protected_symbol(field_text);
            ctx.emit_token(
                node_span(field_node),
                field_text,
                SymbolKind::IdentifierRef,
                Visibility::Public,
                field_protected,
            );
        }
    } else if kind == "method_invocation" {
        // If invoking a method on an explicit receiver object (`obj.foo(...)`):
        // - Imported protected external class (`LoggerFactory.getLogger`, `ResponseEntity.ok`):
        //   mark both qualifier and method `Visibility::Public, protected = true`.
        // - Any other non-`this` receiver (`a.foo()`, `super.foo()`): mark method selector
        //   `Visibility::Public` so L3 local-variable/private-method renames never touch it.
        if let Some(obj_node) = node.child_by_field_name("object") {
            let obj_is_protected_ext = obj_node.kind() == "identifier"
                && ctx
                    .analysis
                    .protected_identifiers
                    .contains(node_text(obj_node, ctx.source));
            if obj_is_protected_ext {
                ctx.emit_token(
                    node_span(obj_node),
                    node_text(obj_node, ctx.source),
                    SymbolKind::IdentifierRef,
                    Visibility::Public,
                    true,
                );
                if let Some(mem_node) = node.child_by_field_name("name") {
                    ctx.emit_token(
                        node_span(mem_node),
                        node_text(mem_node, ctx.source),
                        SymbolKind::IdentifierRef,
                        Visibility::Public,
                        true,
                    );
                }
            } else if obj_node.kind() != "this" {
                if let Some(mem_node) = node.child_by_field_name("name") {
                    let mem_text = node_text(mem_node, ctx.source);
                    let mem_protected = ctx.is_protected_symbol(mem_text);
                    ctx.emit_token(
                        node_span(mem_node),
                        mem_text,
                        SymbolKind::IdentifierRef,
                        Visibility::Public,
                        mem_protected,
                    );
                }
            }
        }
    } else if kind == "method_reference" {
        let mut seen_colon = false;
        let mut mcur = node.walk();
        for ch in node.children(&mut mcur) {
            if ch.kind() == "::" {
                seen_colon = true;
            } else if seen_colon && ch.kind() == "identifier" {
                let text = node_text(ch, ctx.source);
                let protected = ctx.is_protected_symbol(text);
                ctx.emit_token(
                    node_span(ch),
                    text,
                    SymbolKind::IdentifierRef,
                    Visibility::Public,
                    protected,
                );
            }
        }
    } else if kind == "identifier" || kind == "type_identifier" {
        let span = node_span(node);
        if !ctx.handled_spans.contains(&span) {
            let text = node_text(node, ctx.source);
            let protected = ctx.is_protected_symbol(text);
            ctx.emit_token(
                span,
                text,
                SymbolKind::IdentifierRef,
                Visibility::Unknown,
                protected,
            );
        }
        return;
    }

    let next_top_level = kind == "program";
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_java_node(child, next_top_level, ctx);
    }
}

fn mark_descendants_handled(node: Node, handled: &mut HashSet<Span>) {
    handled.insert(node_span(node));
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        mark_descendants_handled(child, handled);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_protected_import_classification() {
        let mut cfg = Config::default();
        cfg.protected_imports.insert("com.vendor.sdk".to_string());

        assert!(is_protected_java_import("java.math.BigDecimal", &cfg));
        assert!(is_protected_java_import("java.util.*", &cfg));
        assert!(is_protected_java_import(
            "static java.util.Collections.emptyList",
            &cfg
        ));
        assert!(is_protected_java_import("jakarta.persistence.Table", &cfg));
        assert!(is_protected_java_import("javax.validation.Valid", &cfg));
        assert!(is_protected_java_import(
            "org.springframework.web.bind.annotation.RestController",
            &cfg
        ));
        assert!(is_protected_java_import(
            "org.apache.ibatis.annotations.Mapper",
            &cfg
        ));
        assert!(is_protected_java_import("org.slf4j.LoggerFactory", &cfg));
        assert!(is_protected_java_import("lombok.Data", &cfg));
        assert!(is_protected_java_import(
            "com.fasterxml.jackson.annotation.JsonProperty",
            &cfg
        ));
        assert!(is_protected_java_import("com.vendor.sdk.Client", &cfg));

        assert!(!is_protected_java_import(
            "com.acme.payroll.service.PayrollService",
            &cfg
        ));
        assert!(!is_protected_java_import(
            "com.acme.payroll.model.PayrollRecord",
            &cfg
        ));
    }

    #[test]
    fn java_ast_extracts_package_imports_public_type_annotations_strings_comments_and_stems() {
        let src = r#"package com.acme.payroll.controller;

import java.math.BigDecimal;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.slf4j.Logger;
import lombok.Data;
import com.acme.payroll.model.PayrollRecord;
import com.acme.payroll.service.PayrollService;

/**
 * 薪酬核算接口：根据子公司查询月度发薪明细
 */
@RestController
@RequestMapping("/api/v1/payroll")
public class PayrollController {
    private static final String ERP_SYNC_API_KEY = "sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c";
    private final PayrollService payrollService;

    public PayrollController(PayrollService payrollService) {
        this.payrollService = payrollService;
    }

    // Fetch subsidiaries payroll summary
    @GetMapping("/subsidiaries/{subsidiaryId}/payrolls")
    public List<PayrollRecord> getSubsidiariesByPayroll(String subsidiaryCode) {
        String sql = """
            SELECT payroll_id, subsidiary_code
            FROM t_payroll_record
            """;
        BigDecimal zero = BigDecimal.ZERO;
        return payrollService.findBySubsidiary(subsidiaryCode, sql, zero);
    }

    private BigDecimal computeInternalBonus(BigDecimal gross, BigDecimal tax) {
        return gross.subtract(tax);
    }
}
"#;

        let cfg = Config::default();
        let analysis = JavaAnalyzer.analyze(
            src,
            Path::new("src/main/java/com/acme/payroll/controller/PayrollController.java"),
            &cfg,
        );

        assert_eq!(analysis.language, Some(LanguageKind::Java));
        assert_eq!(
            analysis.package_name.as_deref(),
            Some("com.acme.payroll.controller")
        );
        assert_eq!(
            analysis.public_type_name.as_deref(),
            Some("PayrollController")
        );

        // Verify external vs internal import classification
        assert_eq!(analysis.imports.len(), 9);
        let protected_imports: Vec<&str> = analysis
            .imports
            .iter()
            .filter(|i| i.is_external_protected)
            .map(|i| i.raw_path.as_str())
            .collect();
        let internal_imports: Vec<&str> = analysis
            .imports
            .iter()
            .filter(|i| !i.is_external_protected)
            .map(|i| i.raw_path.as_str())
            .collect();
        assert_eq!(protected_imports.len(), 7);
        assert_eq!(
            internal_imports,
            vec![
                "com.acme.payroll.model.PayrollRecord",
                "com.acme.payroll.service.PayrollService"
            ]
        );

        // Protected external simple identifiers recorded
        assert!(analysis.protected_identifiers.contains("BigDecimal"));
        assert!(analysis.protected_identifiers.contains("RestController"));
        assert!(analysis.protected_identifiers.contains("RequestMapping"));
        assert!(analysis.protected_identifiers.contains("Logger"));
        assert!(analysis.protected_identifiers.contains("Data"));

        // Comments (Javadoc with CJK + ASCII line comment)
        assert_eq!(analysis.comments.len(), 2);
        assert!(analysis.comments[0].is_block);
        assert!(analysis.comments[0].is_doc);
        assert!(analysis.comments[0].has_non_ascii);
        assert!(!analysis.comments[1].is_block);
        assert!(!analysis.comments[1].has_non_ascii);

        // Strings (annotation route literals, API key, text block SQL)
        assert!(analysis.strings.len() >= 4);
        assert!(analysis.strings.iter().any(|s| s.is_raw));
        let string_texts: Vec<&str> = analysis
            .strings
            .iter()
            .map(|s| &src[s.span.start..s.span.end])
            .collect();
        assert!(string_texts.contains(&"\"/api/v1/payroll\""));
        assert!(string_texts.contains(&"\"/subsidiaries/{subsidiaryId}/payrolls\""));
        assert!(string_texts
            .iter()
            .any(|s| s.starts_with("\"\"\"") && s.contains("t_payroll_record")));

        // Verify constructor & class declarations extracted with exact spans
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::ClassDecl
                && t.text == "PayrollController"
                && &src[t.span.start..t.span.end] == "PayrollController"
                && t.visibility == Visibility::Public
        }));
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::ConstructorDecl
                && t.text == "PayrollController"
                && &src[t.span.start..t.span.end] == "PayrollController"
        }));

        // Verify protected annotations & JDK references are marked protected
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::Annotation && t.text == "RestController" && t.protected
        }));
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::IdentifierRef && t.text == "BigDecimal" && t.protected
        }));

        // Verify private symbols are listed in local_symbols for L3
        assert!(analysis
            .local_symbols
            .iter()
            .any(|t| t.text == "computeInternalBonus"));
        assert!(analysis
            .local_symbols
            .iter()
            .any(|t| t.text == "payrollService"));

        // Verify candidate business stems discovered cleanly without secret/stdlib noise
        assert!(analysis.candidate_stems.contains("acme"));
        assert!(analysis.candidate_stems.contains("payroll"));
        assert!(analysis.candidate_stems.contains("subsidiary"));
        assert!(analysis.candidate_stems.contains("bonus"));
        assert!(analysis.candidate_stems.contains("erp"));
        assert!(!analysis.candidate_stems.contains("springframework"));
        assert!(!analysis.candidate_stems.contains("bigdecimal"));
        assert!(!analysis.candidate_stems.contains("sk"));
    }

    #[test]
    fn java_nested_public_class_record_escaped_quotes_and_crlf_spans() {
        let src = "package com.acme.payroll.model;\r\n\r\nimport org.slf4j.Logger;\r\nimport org.slf4j.LoggerFactory;\r\nimport jakarta.persistence.Table;\r\n\r\n@Table(\"t_payroll_record\")\r\npublic class PayrollRecord {\r\n    private static final Logger LOG = LoggerFactory.getLogger(PayrollRecord.class);\r\n    public static final String PAYROLL_STATUS_PENDING = \"\\\"payroll\\\"\";\r\n\r\n    public static class PayrollSummary {\r\n        public int payrollsCount;\r\n    }\r\n}\r\n";
        let cfg = Config::default();
        let analysis = JavaAnalyzer.analyze(
            src,
            Path::new("src/main/java/com/acme/payroll/model/PayrollRecord.java"),
            &cfg,
        );

        // Nested `public static class PayrollSummary` must NOT override top-level `PayrollRecord`
        assert_eq!(analysis.public_type_name.as_deref(), Some("PayrollRecord"));
        // Static call on imported protected class `LoggerFactory.getLogger` is protected
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::IdentifierRef && t.text == "getLogger" && t.protected
        }));
        // Escaped quote string literal parsed cleanly with exact span
        assert!(analysis
            .strings
            .iter()
            .any(|s| { &src[s.span.start..s.span.end] == "\"\\\"payroll\\\"\"" }));
        // Every extracted token span matches source slice byte-for-byte
        for tok in &analysis.tokens {
            assert_eq!(
                &src[tok.span.start..tok.span.end],
                tok.text,
                "span mismatch for token {:?}",
                tok
            );
        }

        // Verify Java `record`, `interface`, and `enum` primary public type extraction
        let rec_src = "package com.acme.payroll;\npublic record PayrollView(String payrollId) {}\n";
        let rec_a = JavaAnalyzer.analyze(rec_src, Path::new("PayrollView.java"), &cfg);
        assert_eq!(rec_a.public_type_name.as_deref(), Some("PayrollView"));

        let iface_src = "package com.acme.payroll;\npublic interface PayrollRepository {}\n";
        let iface_a = JavaAnalyzer.analyze(iface_src, Path::new("PayrollRepository.java"), &cfg);
        assert_eq!(
            iface_a.public_type_name.as_deref(),
            Some("PayrollRepository")
        );

        let enum_src =
            "package com.acme.payroll;\npublic enum PayrollState { PENDING, APPROVED }\n";
        let enum_a = JavaAnalyzer.analyze(enum_src, Path::new("PayrollState.java"), &cfg);
        assert_eq!(enum_a.public_type_name.as_deref(), Some("PayrollState"));
    }

    #[test]
    fn java_member_access_selectors_distinguished_from_local_parameters() {
        let src = "class B {\n    int f(A a, int zorbix) {\n        return a.zorbix + this.zorbix + a.helper(zorbix) + zorbix;\n    }\n}\n";
        let cfg = Config::default();
        let analysis = JavaAnalyzer.analyze(src, Path::new("B.java"), &cfg);

        // `collect_java_member_selector_spans` captures `a.zorbix`, `this.zorbix`, and `a.helper`
        // but NEVER the parameter decl `int zorbix`, the argument `a.helper(zorbix)`, or `+ zorbix`!
        let selector_spans = collect_java_member_selector_spans(src);
        let selector_texts: Vec<&str> = selector_spans
            .iter()
            .map(|s| &src[s.start..s.end])
            .collect();
        assert_eq!(selector_texts, vec!["zorbix", "zorbix", "helper"]);

        // On `analysis.tokens`, `a.zorbix` and `this.zorbix` have `Visibility::Public` while
        // bare references `(zorbix)` and `+ zorbix` have `Visibility::Unknown`, and
        // parameter declaration `int zorbix` has `ParameterDecl / Private`.
        let zorbix_tokens: Vec<&ExtractedToken> = analysis
            .tokens
            .iter()
            .filter(|t| t.text == "zorbix")
            .collect();
        assert_eq!(zorbix_tokens.len(), 5);
        assert_eq!(zorbix_tokens[0].kind, SymbolKind::ParameterDecl);
        assert_eq!(zorbix_tokens[0].visibility, Visibility::Private);
        assert_eq!(zorbix_tokens[1].kind, SymbolKind::IdentifierRef);
        assert_eq!(zorbix_tokens[1].visibility, Visibility::Public); // a.zorbix
        assert_eq!(zorbix_tokens[2].kind, SymbolKind::IdentifierRef);
        assert_eq!(zorbix_tokens[2].visibility, Visibility::Public); // this.zorbix
        assert_eq!(zorbix_tokens[3].kind, SymbolKind::IdentifierRef);
        assert_eq!(zorbix_tokens[3].visibility, Visibility::Unknown); // a.helper(zorbix)
        assert_eq!(zorbix_tokens[4].kind, SymbolKind::IdentifierRef);
        assert_eq!(zorbix_tokens[4].visibility, Visibility::Unknown); // + zorbix
                                                                      // Member selectors stay `protected == false` so L2 stem mapping still applies to them!
        assert!(!zorbix_tokens[1].protected);
        assert!(!zorbix_tokens[2].protected);
    }
}
