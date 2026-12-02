//! Go language analyzer (`.go`) backed by `tree-sitter-go`:
//! extracts package, internal vs stdlib/third-party imports, exported vs unexported visibility,
//! types/structs/interfaces/functions/methods/fields/constants/variables, struct tags,
//! interpreted & raw backtick strings, comments, protected stdlib selectors, and candidate stems.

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

/// Returns true if a Go comment is an executable compiler directive or build constraint
/// that MUST be preserved verbatim (never stripped or stem-mapped), including:
/// - `//go:build ...`, `//go:embed ...`, `//go:generate ...`, `//go:noinline`, `//go:linkname`,
///   and any other `//go:<name>` directive (no space between `//` and `go:`)
/// - Legacy build constraints: `// +build ...`
/// - Line directives: `//line ...` and `/*line ...*/`
/// - cgo / gccgo directives: `//export ...`, `//extern ...`, `// #cgo ...`
pub fn is_go_compiler_directive(comment_text: &str) -> bool {
    if let Some(after_slashes) = comment_text.strip_prefix("//") {
        // Modern Go directives: `//go:<letter>...` (no whitespace between `//` and `go:`).
        if let Some(rest) = after_slashes.strip_prefix("go:") {
            if rest.as_bytes().first().map_or(false, |b| b.is_ascii_alphabetic()) {
                return true;
            }
        }
        // Line directives: `//line ...`
        if after_slashes.starts_with("line ") {
            return true;
        }
        // cgo / gccgo directives: `//export ...`, `//extern ...`
        if after_slashes.starts_with("export ") || after_slashes.starts_with("extern ") {
            return true;
        }
        // Legacy Go build constraint: `//` + 1+ spaces/tabs + `+build` (followed by space/tab or EOL)
        let trimmed_ws = after_slashes.trim_start_matches(|c| c == ' ' || c == '\t');
        if trimmed_ws.len() < after_slashes.len() {
            if let Some(after_build) = trimmed_ws.strip_prefix("+build") {
                if after_build.is_empty()
                    || after_build.starts_with(' ')
                    || after_build.starts_with('\t')
                {
                    return true;
                }
            }
            if let Some(after_cgo) = trimmed_ws.strip_prefix("#cgo") {
                if after_cgo.is_empty()
                    || after_cgo.starts_with(' ')
                    || after_cgo.starts_with('\t')
                {
                    return true;
                }
            }
        }
        return false;
    }

    if let Some(after_block) = comment_text.strip_prefix("/*") {
        if after_block.starts_with("line ") {
            return true;
        }
    }

    false
}

/// Collect exact byte spans of Go member-access selector identifiers that CANNOT reference a
/// function-local variable or parameter (so L3 local obfuscation never renames them):
/// - `selector_expression` right-hand `field` (`a.zorbix`, `s.field`, `pkg.Func`)
/// - `qualified_type` right-hand `name` (`pkg.Type`)
/// - struct `composite_literal` `keyed_element` field keys (`A{zorbix: zorbix}` -> key `zorbix` only)
pub fn collect_go_member_selector_spans(source: &str) -> BTreeSet<Span> {
    go_key_bindings(source).0
}

/// A bare key is a field label in a struct, but an expression in a map, array
/// or slice. If the literal type is external, aliased, implicit, or otherwise
/// ambiguous, keep that spelling at L2 throughout this file.
pub(crate) fn go_key_bindings(source: &str) -> (BTreeSet<Span>, BTreeSet<String>) {
    let mut selectors = BTreeSet::new();
    let mut ambiguous = BTreeSet::new();
    let mut parser = Parser::new();
    if parser.set_language(tree_sitter_go::language()).is_err() {
        return (selectors, ambiguous);
    }
    let tree = match parser.parse(source, None) {
        Some(t) => t,
        None => return (selectors, ambiguous),
    };
    let mut types = std::collections::BTreeMap::new();
    let mut keyed = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "type_spec" | "type_alias" => {
                if let (Some(name), Some(rhs)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("type"),
                ) {
                    // Only a package-level declaration can classify literals file-wide.
                    // A local type can shadow a type from another file; leave that
                    // spelling unresolved instead of assigning its keys the wrong role.
                    let package_level = node
                        .parent()
                        .and_then(|decl| decl.parent())
                        .map_or(false, |scope| scope.kind() == "source_file");
                    let class = if package_level { rhs.kind() } else { "unknown" };
                    types
                        .entry(node_text(name, source))
                        .and_modify(|v| *v = "unknown")
                        .or_insert(class);
                }
            }
            "parameter_declaration"
                if node.parent().map_or(false, |p| p.kind() == "type_parameter_list") =>
            {
                // The locked Go grammar represents grouped type parameters as a
                // parameter_declaration with multiple name children.
                let mut cursor = node.walk();
                for name in node.children_by_field_name("name", &mut cursor) {
                    types.insert(node_text(name, source), "unknown");
                }
            }
            "selector_expression" | "qualified_type" => {
                let field = if node.kind() == "selector_expression" {
                    "field"
                } else {
                    "name"
                };
                if let Some(n) = node.child_by_field_name(field) {
                    selectors.insert(node_span(n));
                }
            }
            "keyed_element" => keyed.push(node),
            _ => (),
        }
        let mut cur = node.walk();
        stack.extend(node.children(&mut cur));
    }
    for elem in keyed {
        let key = match elem.named_child(0) {
            Some(n) if n.kind() == "literal_element" && n.named_child_count() == 1 => {
                n.named_child(0)
            }
            n => n,
        };
        let key = match key {
            Some(n) if matches!(n.kind(), "identifier" | "field_identifier") => n,
            _ => continue,
        };
        let typ = elem
            .parent()
            .and_then(|body| body.parent())
            .filter(|p| p.kind() == "composite_literal")
            .and_then(|lit| lit.child_by_field_name("type"));
        let class = typ.map(|t| {
            if t.kind() == "type_identifier" {
                types
                    .get(node_text(t, source))
                    .copied()
                    .unwrap_or("unknown")
            } else {
                t.kind()
            }
        });
        match class {
            Some("struct_type") => {
                selectors.insert(node_span(key));
            }
            Some("map_type" | "array_type" | "slice_type" | "implicit_length_array_type") => (),
            _ => {
                ambiguous.insert(node_text(key, source).to_owned());
            }
        }
    }
    (selectors, ambiguous)
}

/// Go source analyzer backed by `tree-sitter-go`.
#[derive(Debug, Default, Clone, Copy)]
pub struct GoAnalyzer;

impl LanguageAnalyzer for GoAnalyzer {
    fn kind(&self) -> LanguageKind {
        LanguageKind::Go
    }

    fn analyze(&self, source: &str, rel_path: &Path, config: &Config) -> FileAnalysis {
        analyze_go(source, rel_path, config)
    }

    fn is_protected_import(&self, import_path: &str, config: &Config) -> bool {
        is_protected_go_import(import_path, config)
    }
}

/// Returns true if a Go identifier is exported (starts with an ASCII uppercase letter).
pub fn is_go_exported(ident: &str) -> bool {
    ident
        .as_bytes()
        .first()
        .map_or(false, |b| b.is_ascii_uppercase())
}

/// Both the module itself and siblings under the same owner are internal.
pub(crate) fn module_names(source: &str) -> impl Iterator<Item = &str> {
    source.lines().filter_map(|line| {
        let mut fields = line.split("//").next().unwrap_or("").split_whitespace();
        if fields.next() != Some("module") {
            return None;
        }
        fields.next().map(|s| s.trim_matches('"'))
    })
}

pub(crate) fn module_prefixes(source: &str) -> BTreeSet<String> {
    let mut prefixes = BTreeSet::new();
    for path in module_names(source).filter(|p| !p.is_empty()) {
        prefixes.insert(path.into());
        let mut parts = path.split('/');
        if let (Some(host), Some(owner), Some(_)) = (parts.next(), parts.next(), parts.next()) {
            if host.contains('.') && !owner.is_empty() {
                prefixes.insert(format!("{}/{}", host, owner));
            }
        }
    }
    prefixes
}

/// Returns true for Go standard-library and protected external imports.
pub fn is_protected_go_import(import_path: &str, config: &Config) -> bool {
    let p = import_path.trim().trim_matches('"').trim_matches('`');
    if p.is_empty() {
        return true;
    }
    if config.internal_go_modules.iter().any(|m| {
        p == m
            || p.strip_prefix(m)
                .map_or(false, |tail| tail.starts_with('/'))
    }) {
        return false;
    }
    // Go standard library packages contain no '.' in their first path segment.
    let first_seg = p.split('/').next().unwrap_or("");
    if !first_seg.contains('.') {
        return true;
    }
    const PUBLIC_THIRD_PARTY_PREFIXES: &[&str] = &[
        "github.com/",
        "golang.org/",
        "google.golang.org/",
        "gopkg.in/",
        "go.uber.org/",
        "go.opentelemetry.io/",
        "k8s.io/",
        "sigs.k8s.io/",
        "cloud.google.com/",
        "go.etcd.io/",
        "gorm.io/",
        "entgo.io/",
        "honnef.co/",
        "mvdan.cc/",
        "rsc.io/",
        "go.mongodb.org/",
        "buf.build/",
        "connectrpc.com/",
        "cel.dev/",
        "dario.cat/",
        "filippo.io/",
    ];
    if PUBLIC_THIRD_PARTY_PREFIXES
        .iter()
        .any(|pre| p.starts_with(pre))
    {
        return true;
    }
    config.protected_imports.iter().any(|pre| {
        let clean = pre.trim().trim_end_matches('/');
        !clean.is_empty() && (p == clean || p.starts_with(&format!("{}/", clean)))
    })
}

/// Derive the default package qualifier identifier from a Go import path
/// (e.g. `"net/http"` -> `"http"`, `"gopkg.in/yaml.v3"` -> `"yaml"`, `"github.com/a/b/v2"` -> `"b"`).
fn default_go_package_qualifier(import_path: &str) -> Option<String> {
    let segs: Vec<&str> = import_path
        .trim()
        .trim_matches('"')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return None;
    }
    let last = segs[segs.len() - 1];
    let candidate = if is_major_version_segment(last) && segs.len() >= 2 {
        segs[segs.len() - 2]
    } else {
        last
    };
    // Strip `.v3`-style suffix (e.g., `yaml.v3` -> `yaml`).
    let stripped = match candidate.rfind('.') {
        Some(dot) if is_major_version_segment(&candidate[dot + 1..]) => &candidate[..dot],
        _ => candidate,
    };
    // Strip leading `go-` prefix convention if present? Keep exact segment name (`yaml`, `gin`, `http`).
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_string())
    }
}

fn is_major_version_segment(seg: &str) -> bool {
    seg.len() >= 2 && seg.starts_with('v') && seg.as_bytes()[1..].iter().all(|b| b.is_ascii_digit())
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

fn analyze_go(source: &str, _rel_path: &Path, config: &Config) -> FileAnalysis {
    let mut analysis = FileAnalysis {
        language: Some(LanguageKind::Go),
        ..FileAnalysis::default()
    };

    let mut parser = Parser::new();
    if parser.set_language(tree_sitter_go::language()).is_err() {
        return analysis;
    }
    let tree = match parser.parse(source, None) {
        Some(t) => t,
        None => return analysis,
    };

    let root = tree.root_node();
    let mut protected_idents_lower: HashSet<String> = HashSet::new();
    let mut handled_spans: HashSet<Span> = HashSet::new();

    // Pass 1: Extract package clause and all import declarations first so
    // `analysis.protected_identifiers` knows all imported stdlib/external qualifiers.
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "package_clause" => {
                extract_package_clause(
                    child,
                    source,
                    config,
                    &protected_idents_lower,
                    &mut handled_spans,
                    &mut analysis,
                );
            }
            "import_declaration" => {
                extract_import_declaration(
                    child,
                    source,
                    config,
                    &mut protected_idents_lower,
                    &mut handled_spans,
                    &mut analysis,
                );
            }
            _ => {}
        }
    }

    // Pass 2: Full recursive AST walk for comments, strings, struct tags, declarations,
    // selectors, qualified types, and identifier references.
    let mut ctx = GoWalkCtx {
        source,
        config,
        protected_idents_lower: &mut protected_idents_lower,
        analysis: &mut analysis,
        handled_spans,
    };
    walk_go_node(root, false, &mut ctx);

    analysis
        .tokens
        .sort_by_key(|t| (t.span.start, t.span.end));
    analysis
        .comments
        .sort_by_key(|c| (c.span.start, c.span.end));
    analysis
        .strings
        .sort_by_key(|s| (s.span.start, s.span.end));
    analysis
        .local_symbols
        .sort_by_key(|t| (t.span.start, t.span.end));

    analysis
}

fn extract_package_clause(
    node: Node,
    source: &str,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    handled_spans: &mut HashSet<Span>,
    analysis: &mut FileAnalysis,
) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "package_identifier" {
            let pkg = node_text(child, source).trim().to_string();
            let span = node_span(child);
            handled_spans.insert(span);
            let pkg_lower = pkg.to_ascii_lowercase();
            let protected = pkg == "main"
                || wordlists::is_protected_word(&pkg_lower, &config.protected_words);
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
    handled_spans: &mut HashSet<Span>,
    analysis: &mut FileAnalysis,
) {
    let mut stack = vec![node];
    while let Some(curr) = stack.pop() {
        if curr.kind() == "import_spec" {
            extract_import_spec(
                curr,
                source,
                config,
                protected_idents_lower,
                handled_spans,
                analysis,
            );
            continue;
        }
        let mut cursor = curr.walk();
        let children: Vec<Node> = curr.children(&mut cursor).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
}

fn extract_import_spec(
    spec: Node,
    source: &str,
    config: &Config,
    protected_idents_lower: &mut HashSet<String>,
    handled_spans: &mut HashSet<Span>,
    analysis: &mut FileAnalysis,
) {
    let path_node = match spec.child_by_field_name("path") {
        Some(n) => n,
        None => return,
    };

    let outer_span = node_span(path_node);
    handled_spans.insert(outer_span);

    let full_literal = node_text(path_node, source);
    let (raw_path, inner_span) = if full_literal.len() >= 2
        && ((full_literal.starts_with('"') && full_literal.ends_with('"'))
            || (full_literal.starts_with('`') && full_literal.ends_with('`')))
    {
        (
            full_literal[1..full_literal.len() - 1].to_string(),
            Span::new(outer_span.start + 1, outer_span.end - 1),
        )
    } else {
        (full_literal.to_string(), outer_span)
    };
    handled_spans.insert(inner_span);

    let alias = spec.child_by_field_name("name").map(|n| {
        handled_spans.insert(node_span(n));
        node_text(n, source).trim().to_string()
    });

    let is_external_protected = is_protected_go_import(&raw_path, config);

    if is_external_protected {
        let qualifier = match alias.as_deref() {
            Some(a) if a != "_" && a != "." && !a.is_empty() => Some(a.to_string()),
            _ => default_go_package_qualifier(&raw_path),
        };
        if let Some(q) = qualifier {
            analysis.protected_identifiers.insert(q.clone());
            protected_idents_lower.insert(q.to_ascii_lowercase());
        }
        for seg in raw_path.split('/') {
            for sub in seg.split('.') {
                if !sub.is_empty() {
                    protected_idents_lower.insert(sub.to_ascii_lowercase());
                }
            }
        }
    } else {
        // Internal module import: skip the domain prefix (first segment if it contains `.`) when
        // collecting stems? No: `git.acme-corp.internal/finops/payroll-gateway` has `acme`,
        // `finops`, `payroll` which SHOULD be discovered! (`git`, `corp`, `internal`, `gateway`
        // are already protected words!)
        collect_candidate_stems(
            &raw_path,
            config,
            protected_idents_lower,
            &mut analysis.candidate_stems,
        );
    }

    analysis.imports.push(ImportInfo {
        raw_path: raw_path.clone(),
        span: inner_span,
        is_external_protected,
        alias,
    });
    analysis.tokens.push(ExtractedToken {
        span: inner_span,
        text: raw_path,
        kind: SymbolKind::Import,
        visibility: Visibility::Public,
        protected: is_external_protected,
    });
}

pub(crate) fn is_standard_go_interface_method(name: &str) -> bool {
    matches!(
        name,
        "Error"
            | "String"
            | "ServeHTTP"
            | "Read"
            | "Write"
            | "Close"
            | "MarshalJSON"
            | "UnmarshalJSON"
            | "MarshalText"
            | "UnmarshalText"
            | "MarshalYAML"
            | "UnmarshalYAML"
            | "Scan"
            | "Value"
            | "Len"
            | "Less"
            | "Swap"
            | "Unwrap"
            | "GoString" | "Format" | "Seek" | "Flush" | "MarshalBinary" | "UnmarshalBinary"
            | "Is" | "As" | "Timeout" | "Temporary" | "Next" | "Err" | "Done" | "Deadline"
    )
}

struct GoWalkCtx<'a> {
    source: &'a str,
    config: &'a Config,
    protected_idents_lower: &'a mut HashSet<String>,
    analysis: &'a mut FileAnalysis,
    handled_spans: HashSet<Span>,
}

impl<'a> GoWalkCtx<'a> {
    fn is_protected_symbol(&self, text: &str) -> bool {
        if text == "_" {
            return true;
        }
        if self.analysis.protected_identifiers.contains(text) {
            return true;
        }
        let lower = text.to_ascii_lowercase();
        wordlists::is_go_stdlib_or_keyword(&lower)
            || self.config.protected_words.contains(&lower)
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
            && text != "_"
            && matches!(
                kind,
                SymbolKind::TypeDecl
                    | SymbolKind::StructDecl
                    | SymbolKind::InterfaceDecl
                    | SymbolKind::FunctionDecl
                    | SymbolKind::MethodDecl
                    | SymbolKind::FieldDecl
                    | SymbolKind::VariableDecl
                    | SymbolKind::ConstantDecl
                    | SymbolKind::ParameterDecl
            )
            && matches!(visibility, Visibility::Internal | Visibility::Private)
        {
            self.analysis.local_symbols.push(tok.clone());
        }
        if !protected
            && !matches!(
                kind,
                SymbolKind::Comment | SymbolKind::StringLiteral | SymbolKind::StructTag
            )
        {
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

fn go_decl_visibility(name: &str, in_function: bool) -> Visibility {
    if in_function {
        Visibility::Private
    } else if is_go_exported(name) {
        Visibility::Public
    } else {
        Visibility::Internal
    }
}

/// Extract candidate stems from Go struct tag values (e.g. `` `json:"payroll_id,omitempty" db:"payroll_id"` ``)
/// while skipping tag keys (`json`, `db`, `yaml`) and standard tag options (`omitempty`, `inline`, `-`).
fn extract_stems_from_struct_tag(
    tag_literal: &str,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    out: &mut std::collections::BTreeSet<String>,
) {
    let inner = tag_literal.trim_matches('`').trim_matches('"');
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Find quoted tag value after `:`
        if bytes[i] == b'"' {
            let val_start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let ch_len = inner[i + 1..]
                        .chars()
                        .next()
                        .map_or(1, |c| c.len_utf8());
                    i = (i + 1 + ch_len).min(bytes.len());
                } else {
                    i += 1;
                }
            }
            let val = &inner[val_start..i.min(bytes.len())];
            // First comma-separated part is the serialized field name (rest are options like `omitempty`).
            if let Some(field_name) = val.split(',').next() {
                let clean = field_name.trim();
                if !clean.is_empty() && clean != "-" {
                    collect_candidate_stems(clean, config, protected_idents_lower, out);
                }
            }
        }
        i += 1;
    }
}

fn walk_go_node(node: Node, in_function: bool, ctx: &mut GoWalkCtx) {
    let kind = node.kind();

    // Package & import declarations already handled in Pass 1 (still scan comments inside import blocks).
    if kind == "package_clause" {
        return;
    }
    if kind == "import_declaration" {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() == "comment" {
                walk_go_node(child, in_function, ctx);
            } else if child.kind() == "import_spec_list" {
                let mut ic = child.walk();
                for sub in child.children(&mut ic) {
                    if sub.kind() == "comment" {
                        walk_go_node(sub, in_function, ctx);
                    }
                }
            }
        }
        return;
    }

    // Comments (classify executable Go compiler directives & build constraints separately!)
    if kind == "comment" {
        let text = node_text(node, ctx.source);
        let span = node_span(node);
        let is_block = text.starts_with("/*");
        let has_non_ascii = !text.is_ascii();
        let is_directive = is_go_compiler_directive(text);
        if !is_directive {
            ctx.analysis.comments.push(CommentSpan {
                span,
                is_block,
                is_doc: false,
                has_non_ascii,
            });
        }
        ctx.emit_token(
            span,
            text,
            SymbolKind::Comment,
            Visibility::Unknown,
            is_directive,
        );
        return;
    }

    // String literals (struct tags are handled inside `field_declaration` before descending!)
    if kind == "interpreted_string_literal" || kind == "raw_string_literal" {
        let span = node_span(node);
        if ctx.handled_spans.contains(&span) {
            return;
        }
        let text = node_text(node, ctx.source);
        let is_raw = kind == "raw_string_literal";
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
        let inner = if is_raw {
            text.trim_matches('`')
        } else {
            text.trim_matches('"')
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

    // Qualified type: e.g. `http.ResponseWriter`, `context.Context`, `sql.DB`
    if kind == "qualified_type" {
        if let (Some(pkg_node), Some(name_node)) = (
            node.child_by_field_name("package"),
            node.child_by_field_name("name"),
        ) {
            let pkg_text = node_text(pkg_node, ctx.source);
            let name_text = node_text(name_node, ctx.source);
            let pkg_protected = ctx.is_protected_symbol(pkg_text);
            let name_protected = pkg_protected || ctx.is_protected_symbol(name_text);
            if pkg_protected {
                ctx.analysis
                    .protected_identifiers
                    .insert(name_text.to_string());
                ctx.analysis
                    .protected_identifiers
                    .insert(format!("{}.{}", pkg_text, name_text));
                ctx.protected_idents_lower
                    .insert(name_text.to_ascii_lowercase());
            }
            ctx.emit_token(
                node_span(pkg_node),
                pkg_text,
                SymbolKind::IdentifierRef,
                Visibility::Public,
                pkg_protected,
            );
            ctx.emit_token(
                node_span(name_node),
                name_text,
                SymbolKind::IdentifierRef,
                if is_go_exported(name_text) {
                    Visibility::Public
                } else {
                    Visibility::Internal
                },
                name_protected,
            );
            return;
        }
    }

    // Selector expression: e.g. `fmt.Sprintf`, `http.StatusOK`, `json.Marshal`, `strings.TrimSpace`
    if kind == "selector_expression" {
        if let (Some(op_node), Some(field_node)) = (
            node.child_by_field_name("operand"),
            node.child_by_field_name("field"),
        ) {
            let op_is_protected_pkg = op_node.kind() == "identifier"
                && ctx
                    .analysis
                    .protected_identifiers
                    .contains(node_text(op_node, ctx.source));
            if op_is_protected_pkg {
                let op_text = node_text(op_node, ctx.source);
                let field_text = node_text(field_node, ctx.source);
                ctx.analysis
                    .protected_identifiers
                    .insert(field_text.to_string());
                ctx.analysis
                    .protected_identifiers
                    .insert(format!("{}.{}", op_text, field_text));
                ctx.protected_idents_lower
                    .insert(field_text.to_ascii_lowercase());
                ctx.emit_token(
                    node_span(op_node),
                    op_text,
                    SymbolKind::IdentifierRef,
                    Visibility::Public,
                    true,
                );
                ctx.emit_token(
                    node_span(field_node),
                    field_text,
                    SymbolKind::IdentifierRef,
                    if is_go_exported(field_text) {
                        Visibility::Public
                    } else {
                        Visibility::Internal
                    },
                    true,
                );
                return;
            }
        }
    }

    // Declarations
    if kind == "type_spec" {
        let sym_kind = match node.child_by_field_name("type").map(|t| t.kind()) {
            Some("struct_type") => SymbolKind::StructDecl,
            Some("interface_type") => SymbolKind::InterfaceDecl,
            _ => SymbolKind::TypeDecl,
        };
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, ctx.source);
            let vis = go_decl_visibility(name, in_function);
            let protected = ctx.is_protected_symbol(name);
            ctx.emit_token(node_span(name_node), name, sym_kind, vis, protected);
        }
    } else if kind == "function_declaration" {
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, ctx.source);
            let vis = go_decl_visibility(name, false);
            let protected = name == "main" || name == "init" || ctx.is_protected_symbol(name);
            ctx.emit_token(
                node_span(name_node),
                name,
                SymbolKind::FunctionDecl,
                vis,
                protected,
            );
        }
    } else if kind == "method_declaration" {
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, ctx.source);
            let vis = go_decl_visibility(name, false);
            let protected =
                is_standard_go_interface_method(name) || ctx.is_protected_symbol(name);
            ctx.emit_token(
                node_span(name_node),
                name,
                SymbolKind::MethodDecl,
                vis,
                protected,
            );
        }
    } else if kind == "field_declaration" {
        // Extract struct field names and optional struct tag!
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                let fname = cursor.field_name();
                if fname == Some("name") {
                    let name = node_text(child, ctx.source);
                    let vis = if is_go_exported(name) {
                        Visibility::Public
                    } else {
                        Visibility::Internal
                    };
                    let protected = ctx.is_protected_symbol(name);
                    ctx.emit_token(
                        node_span(child),
                        name,
                        SymbolKind::FieldDecl,
                        vis,
                        protected,
                    );
                } else if fname == Some("tag") {
                    let tag_span = node_span(child);
                    let tag_text = node_text(child, ctx.source);
                    let is_raw = child.kind() == "raw_string_literal";
                    let has_non_ascii = !tag_text.is_ascii();
                    ctx.analysis.strings.push(StringSpan {
                        span: tag_span,
                        is_raw,
                        is_struct_tag: true,
                        has_non_ascii,
                    });
                    ctx.emit_token(
                        tag_span,
                        tag_text,
                        SymbolKind::StructTag,
                        Visibility::Public,
                        false,
                    );
                    extract_stems_from_struct_tag(
                        tag_text,
                        ctx.config,
                        ctx.protected_idents_lower,
                        &mut ctx.analysis.candidate_stems,
                    );
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    } else if kind == "const_spec" || kind == "var_spec" {
        let sym_kind = if kind == "const_spec" {
            SymbolKind::ConstantDecl
        } else {
            SymbolKind::VariableDecl
        };
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                if cursor.field_name() == Some("name") {
                    let name = node_text(child, ctx.source);
                    let vis = go_decl_visibility(name, in_function);
                    let protected = ctx.is_protected_symbol(name);
                    ctx.emit_token(node_span(child), name, sym_kind, vis, protected);
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    } else if kind == "short_var_declaration" {
        if let Some(left) = node.child_by_field_name("left") {
            let mut cursor = left.walk();
            for ch in left.children(&mut cursor) {
                if ch.kind() == "identifier" {
                    let name = node_text(ch, ctx.source);
                    let protected = ctx.is_protected_symbol(name);
                    ctx.emit_token(
                        node_span(ch),
                        name,
                        SymbolKind::VariableDecl,
                        Visibility::Private,
                        protected,
                    );
                }
            }
        }
    } else if kind == "parameter_declaration" || kind == "variadic_parameter_declaration" {
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                if cursor.field_name() == Some("name") {
                    let name = node_text(child, ctx.source);
                    let protected = ctx.is_protected_symbol(name);
                    ctx.emit_token(
                        node_span(child),
                        name,
                        SymbolKind::ParameterDecl,
                        Visibility::Private,
                        protected,
                    );
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    } else if matches!(
        kind,
        "identifier" | "type_identifier" | "field_identifier" | "package_identifier"
    ) {
        let span = node_span(node);
        if !ctx.handled_spans.contains(&span) {
            let text = node_text(node, ctx.source);
            let vis = if is_go_exported(text) {
                Visibility::Public
            } else {
                Visibility::Internal
            };
            let protected = ctx.is_protected_symbol(text);
            ctx.emit_token(span, text, SymbolKind::IdentifierRef, vis, protected);
        }
        return;
    }

    let next_in_fn = in_function
        || matches!(
            kind,
            "function_declaration" | "method_declaration" | "func_literal"
        );
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_go_node(child, next_in_fn, ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_protected_import_classification() {
        let mut cfg = Config::default();
        cfg.protected_imports
            .insert("corp.vendor.example/sdk".to_string());

        // Stdlib
        assert!(is_protected_go_import("fmt", &cfg));
        assert!(is_protected_go_import("net/http", &cfg));
        assert!(is_protected_go_import("database/sql", &cfg));
        assert!(is_protected_go_import("encoding/json", &cfg));
        assert!(is_protected_go_import("context", &cfg));
        // Public third-party
        assert!(is_protected_go_import("gopkg.in/yaml.v3", &cfg));
        assert!(is_protected_go_import("github.com/gin-gonic/gin", &cfg));
        assert!(is_protected_go_import("golang.org/x/sync/errgroup", &cfg));
        // User-configured protected
        assert!(is_protected_go_import("corp.vendor.example/sdk/v2", &cfg));

        // Internal proprietary module paths MUST NOT be protected
        assert!(!is_protected_go_import(
            "git.acme-corp.internal/finops/payroll-gateway/internal/payroll",
            &cfg
        ));
    }

    #[test]
    fn go_ast_extracts_visibility_imports_struct_tags_raw_sql_and_protected_stdlib() {
        let src = r#"package payroll

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"git.acme-corp.internal/finops/payroll-gateway/internal/subsidiary"
)

// 校验发薪金额并写入子公司台账缓存
type PayrollLedger struct {
	PayrollID      string `json:"payroll_id" db:"payroll_id"`
	SubsidiaryCode string `json:"subsidiary_code,omitempty" db:"subsidiary_code"`
	BaseSalary     int64  `json:"base_salary"`
	payrollCache   map[string]*payrollEntry
}

type payrollEntry struct {
	rawToken string
	updated  time.Time
}

func normalizePayrollKey(code string) string {
	return strings.TrimSpace(strings.ToLower(code))
}

func HandlePayrollQuery(w http.ResponseWriter, r *http.Request, db *sql.DB) error {
	ctx := context.Background()
	rawSQL := `SELECT payroll_id, subsidiary_code FROM t_payroll_record WHERE status = 'ACTIVE'`
	var cfg map[string]any
	_ = yaml.Unmarshal([]byte(rawSQL), &cfg)
	if r == nil {
		return errors.New("missing request")
	}
	payload, err := json.Marshal(fmt.Sprintf("%s-%d", ctx, time.Now().Unix()))
	if err != nil {
		return err
	}
	_, _ = w.Write(payload)
	_ = db
	_ = subsidiary.CodeLen
	return nil
}
"#;

        let cfg = Config::default();
        let analysis = GoAnalyzer.analyze(src, Path::new("internal/payroll/ledger.go"), &cfg);

        assert_eq!(analysis.language, Some(LanguageKind::Go));
        assert_eq!(analysis.package_name.as_deref(), Some("payroll"));

        // Imports: 9 protected (8 stdlib + gopkg.in/yaml.v3), 1 internal
        assert_eq!(analysis.imports.len(), 10);
        let internal: Vec<&str> = analysis
            .imports
            .iter()
            .filter(|i| !i.is_external_protected)
            .map(|i| i.raw_path.as_str())
            .collect();
        assert_eq!(
            internal,
            vec!["git.acme-corp.internal/finops/payroll-gateway/internal/subsidiary"]
        );
        // Verify import span matches exact unquoted import path
        for imp in &analysis.imports {
            assert_eq!(&src[imp.span.start..imp.span.end], imp.raw_path);
        }

        // Protected stdlib qualifiers & selectors
        assert!(analysis.protected_identifiers.contains("http"));
        assert!(analysis.protected_identifiers.contains("ResponseWriter"));
        assert!(analysis.protected_identifiers.contains("Request"));
        assert!(analysis.protected_identifiers.contains("sql"));
        assert!(analysis.protected_identifiers.contains("DB"));
        assert!(analysis.protected_identifiers.contains("yaml"));
        assert!(analysis.protected_identifiers.contains("Unmarshal"));
        assert!(analysis.protected_identifiers.contains("TrimSpace"));
        assert!(analysis.protected_identifiers.contains("Sprintf"));
        assert!(analysis.protected_identifiers.contains("Marshal"));

        // Comments: CJK detected
        assert_eq!(analysis.comments.len(), 1);
        assert!(analysis.comments[0].has_non_ascii);
        assert!(!analysis.comments[0].is_block);

        // Struct tags extracted with `SymbolKind::StructTag` and `is_struct_tag == true`
        let struct_tags: Vec<&ExtractedToken> = analysis
            .tokens
            .iter()
            .filter(|t| t.kind == SymbolKind::StructTag)
            .collect();
        assert_eq!(struct_tags.len(), 3);
        assert!(struct_tags
            .iter()
            .any(|t| t.text.contains("json:\"payroll_id\"")));
        assert_eq!(
            analysis.strings.iter().filter(|s| s.is_struct_tag).count(),
            3
        );

        // Raw backtick SQL string extracted with `is_raw == true && !is_struct_tag`
        assert!(analysis.strings.iter().any(|s| {
            s.is_raw
                && !s.is_struct_tag
                && src[s.span.start..s.span.end].contains("t_payroll_record")
        }));

        // Visibility invariant: exported -> Public, unexported -> Internal
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::StructDecl
                && t.text == "PayrollLedger"
                && t.visibility == Visibility::Public
        }));
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::StructDecl
                && t.text == "payrollEntry"
                && t.visibility == Visibility::Internal
        }));
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::FunctionDecl
                && t.text == "HandlePayrollQuery"
                && t.visibility == Visibility::Public
        }));
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::FunctionDecl
                && t.text == "normalizePayrollKey"
                && t.visibility == Visibility::Internal
        }));
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::FieldDecl
                && t.text == "BaseSalary"
                && t.visibility == Visibility::Public
        }));
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::FieldDecl
                && t.text == "rawToken"
                && t.visibility == Visibility::Internal
        }));

        // Local symbols include unexported decls, not exported ones
        assert!(analysis
            .local_symbols
            .iter()
            .any(|t| t.text == "normalizePayrollKey"));
        assert!(analysis
            .local_symbols
            .iter()
            .any(|t| t.text == "payrollEntry"));
        assert!(!analysis
            .local_symbols
            .iter()
            .any(|t| t.text == "HandlePayrollQuery"));

        // Candidate stems discovered cleanly
        assert!(analysis.candidate_stems.contains("payroll"));
        assert!(analysis.candidate_stems.contains("ledger"));
        assert!(analysis.candidate_stems.contains("subsidiary"));
        assert!(analysis.candidate_stems.contains("salary"));
        assert!(analysis.candidate_stems.contains("acme"));
        assert!(analysis.candidate_stems.contains("finops"));
        assert!(!analysis.candidate_stems.contains("yaml"));
        assert!(!analysis.candidate_stems.contains("gopkg"));
        assert!(!analysis.candidate_stems.contains("omitempty"));
    }

    #[test]
    fn go_aliased_imports_embedded_mutex_methods_escaped_quotes_and_crlf_spans() {
        let src = "package payroll\r\n\r\nimport (\r\n\t\"sync\"\r\n\tmyhttp \"net/http\"\r\n)\r\n\r\ntype PayrollStore struct {\r\n\tsync.RWMutex\r\n\tlabel string\r\n}\r\n\r\nfunc (s *PayrollStore) ServePayroll(w myhttp.ResponseWriter) {\r\n\tmsg := \"\\\"payroll\\\"\"\r\n\t_, _ = w.Write([]byte(msg))\r\n}\r\n";
        let cfg = Config::default();
        let analysis = GoAnalyzer.analyze(src, Path::new("internal/payroll/store.go"), &cfg);

        // Aliased protected import `myhttp` protects `myhttp.ResponseWriter`
        assert!(analysis.protected_identifiers.contains("myhttp"));
        assert!(analysis.protected_identifiers.contains("ResponseWriter"));
        // Embedded `sync.RWMutex` protected
        assert!(analysis.protected_identifiers.contains("sync"));
        assert!(analysis.protected_identifiers.contains("RWMutex"));
        // Method decl exported -> Public
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::MethodDecl
                && t.text == "ServePayroll"
                && t.visibility == Visibility::Public
        }));
        // Escaped quote string extracted accurately
        assert!(analysis.strings.iter().any(|s| {
            &src[s.span.start..s.span.end] == "\"\\\"payroll\\\"\""
        }));
        // Byte-exact span invariant for all tokens
        for tok in &analysis.tokens {
            assert_eq!(
                &src[tok.span.start..tok.span.end],
                tok.text,
                "span mismatch for Go token {:?}",
                tok
            );
        }
    }

    #[test]
    fn go_compiler_directives_and_build_constraints_are_protected() {
        let src = "//go:build linux\n// +build !windows\n\npackage p\n\n// normal prose comment\n// go build note with space is prose\n//go:embed assets/*\n//go:generate mockgen -source=foo.go\n//go:noinline\n//go:linkname foo runtime.foo\n//line fake.go:10\n/*line block.go:20*/\nfunc f() {}\n";
        let cfg = Config::default();
        let analysis = GoAnalyzer.analyze(src, Path::new("a.go"), &cfg);

        // Directives must have `SymbolKind::Comment` and `protected == true`
        for directive in [
            "//go:build linux",
            "// +build !windows",
            "//go:embed assets/*",
            "//go:generate mockgen -source=foo.go",
            "//go:noinline",
            "//go:linkname foo runtime.foo",
            "//line fake.go:10",
            "/*line block.go:20*/",
        ] {
            assert!(
                is_go_compiler_directive(directive),
                "expected directive: {}",
                directive
            );
            assert!(
                analysis.tokens.iter().any(|t| {
                    t.kind == SymbolKind::Comment && t.text == directive && t.protected
                }),
                "missing protected Comment token for directive: {}",
                directive
            );
            assert!(
                !analysis
                    .comments
                    .iter()
                    .any(|c| &src[c.span.start..c.span.end] == directive),
                "directive should not be in prose analysis.comments: {}",
                directive
            );
        }

        // Normal prose comments must have `protected == false` and appear in `analysis.comments`
        for prose in [
            "// normal prose comment",
            "// go build note with space is prose",
        ] {
            assert!(
                !is_go_compiler_directive(prose),
                "prose misclassified as directive: {}",
                prose
            );
            assert!(
                analysis.tokens.iter().any(|t| {
                    t.kind == SymbolKind::Comment && t.text == prose && !t.protected
                }),
                "missing unprotected Comment token for prose: {}",
                prose
            );
            assert!(
                analysis
                    .comments
                    .iter()
                    .any(|c| &src[c.span.start..c.span.end] == prose),
                "prose missing from analysis.comments: {}",
                prose
            );
        }
    }

    #[test]
    fn go_member_selector_spans_distinguish_selectors_and_struct_literal_keys() {
        let src = "package p\ntype A struct { zorbix int }\nfunc f(a A, zorbix int) int {\n\tx := A{zorbix: zorbix}\n\treturn a.zorbix + x.zorbix + zorbix\n}\n";
        let spans = collect_go_member_selector_spans(src);
        let selected: Vec<&str> = spans.iter().map(|s| &src[s.start..s.end]).collect();
        // `A{zorbix:` (1), `a.zorbix` (2), `x.zorbix` (3) are member selectors;
        // parameter `zorbix`, value `: zorbix`, and `+ zorbix` are NOT!
        assert_eq!(selected, vec!["zorbix", "zorbix", "zorbix"]);

        // Ensure the standalone `+ zorbix` at end of return statement is NOT in member_selector_spans
        let trailing_pos = src.rfind("zorbix").unwrap();
        assert!(!spans.contains(&Span::new(trailing_pos, trailing_pos + "zorbix".len())));
    }
}
