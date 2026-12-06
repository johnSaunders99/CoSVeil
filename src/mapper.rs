//! Level 2 stem-level isomorphic mapping, Level 3 internal symbol obfuscation + comment
//! stripping/redaction, and synchronized package/path renaming.
//!
//! Owned by the `engine` worker.

use crate::config::{Config, ShadowExportState};
use crate::l1;
use crate::l3::FilePlan;
use crate::lang::{self, go, java, wordlists};
use crate::stemmer;
use crate::types::{
    normalize_rel_path, AnonymizationLevel, CommentSpan, EffectiveCommentPolicy, FileAnalysis,
    LanguageKind, Result, Span, SymbolKind, Visibility,
};
use crate::vault::{is_cosveil_l1_placeholder, is_cosveil_l3_symbol, Vault};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// An anonymized file output ready to be written into a shadow workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedFile {
    pub original_rel_path: String,
    pub shadow_rel_path: String,
    pub content: String,
}

/// Minimal supplementary syntax/protocol tokens (strictly a subset of `wordlists` + XML/SQL
/// structural noise) that must not be mistaken for proprietary stems.
/// All primary English/programming/Java/Go/framework protection lives in `crate::lang::wordlists`
/// so `mapper` and `audit` share one single source of truth.
const EXTRA_TECH_PROTECTED: &[&str] = &[
    "cosveil",
    "comment",
    "xmlns",
    "xsi",
    "schemalocation",
    "doctype",
    "dtd",
    "modelversion",
    "resultmap",
    "resulttype",
    "parametertype",
    "sslmode",
];

static RE_JAVA_IMPORT_LINE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^[ \t]*import[ \t]+(?:static[ \t]+)?([A-Za-z0-9_.*]+)[ \t]*;")
        .expect("valid Java import regex")
});

static RE_JAVA_PACKAGE_LINE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^[ \t]*package[ \t]+([A-Za-z0-9_.]+)[ \t]*;")
        .expect("valid Java package regex")
});

static RE_GO_IMPORT_SINGLE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?m)^[ \t]*import[ \t]+(?:([A-Za-z0-9_.]*)[ \t]+)?"([^"\r\n]+)""#)
        .expect("valid Go single import regex")
});

static RE_GO_IMPORT_BLOCK: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?s)\bimport[ \t]*\(([^)]*)\)").expect("valid Go import block regex")
});

static RE_GO_IMPORT_ENTRY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?m)^[ \t]*(?:([A-Za-z0-9_.]*)[ \t]+)?"([^"\r\n]+)""#)
        .expect("valid Go import entry regex")
});

static RE_GO_MOD_MODULE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^[ \t]*module[ \t]+([^\s]+)").expect("valid go.mod module regex")
});

static RE_GO_MOD_REQUIRE_LINE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:require[ \t]+)?([a-zA-Z0-9._-]+/[a-zA-Z0-9._/-]+)[ \t]+v[0-9][^\r\n]*$",
    )
    .expect("valid go.mod require line regex")
});

static RE_XML_DEP_BLOCK: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?s)<(dependency|parent|plugin)\b[^>]*>.*?</(?:dependency|parent|plugin)>")
        .expect("valid XML dependency block regex")
});

static RE_XML_GROUP_ID: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"<groupId>\s*([^<\s]+)\s*</groupId>").expect("valid XML groupId regex")
});

static RE_XML_DOCTYPE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?s)<!DOCTYPE\b[^>]*>").expect("valid XML DOCTYPE regex"));

static RE_XML_XMLNS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"\b(?:xmlns(?::[A-Za-z0-9_-]+)?|xsi:schemaLocation)\s*=\s*"[^"]*""#)
        .expect("valid XML xmlns regex")
});

static RE_JAVA_PRIVATE_DECL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\bprivate[ \t]+(?:static[ \t]+)?(?:final[ \t]+)?[A-Za-z0-9_<>, \[\]?]+[ \t]+([a-z][A-Za-z0-9_]{2,})[ \t]*\(",
    )
    .expect("valid Java private method regex")
});

/// Build the full forbidden fake-stem set for `Config::validate` and `Vault`.
fn build_forbidden_fakes(config: &Config) -> BTreeSet<String> {
    let mut set = wordlists::reserved_words_set(&config.protected_words);
    for &w in EXTRA_TECH_PROTECTED {
        set.insert(w.to_string());
    }
    for w in &config.protected_words {
        set.insert(w.trim().to_ascii_lowercase());
    }
    set
}

pub(crate) fn is_extra_tech_protected(word_lower: &str) -> bool {
    EXTRA_TECH_PROTECTED.contains(&word_lower)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexRegionKind {
    Comment { is_block: bool },
    String { is_raw: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LexRegion {
    span: Span,
    kind: LexRegionKind,
}

/// Advance past a backslash escape sequence starting at `text.as_bytes()[i] == b'\\'`,
/// ALWAYS landing on a valid UTF-8 character boundary.
/// Handles `\uXXXX` only when all 4 following bytes are ASCII hex digits; otherwise skips
/// `\` plus one full UTF-8 character.
fn advance_escape_end(text: &str, i: usize) -> usize {
    let bytes = text.as_bytes();
    let n = bytes.len();
    if i + 1 >= n {
        return n;
    }
    if bytes[i + 1] == b'u'
        && i + 6 <= n
        && bytes[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit())
    {
        return i + 6;
    }
    let next_len = text[i + 1..]
        .chars()
        .next()
        .map(|c| c.len_utf8())
        .unwrap_or(1);
    (i + 1 + next_len).min(n)
}

/// Lightweight, syntax-aware lexer finding comment & string spans across Java, Go, SQL,
/// YAML, XML, Properties, TOML, JSON, Env, and GoMod.
/// Correctly handles Java text blocks (`"""..."""`), Go raw backtick strings (`` `...` ``),
/// and escaped quotes (`"\"payroll\""`)!
fn scan_lex_regions(content: &str, kind: LanguageKind, analysis: &FileAnalysis) -> Vec<LexRegion> {
    let bytes = content.as_bytes();
    let n = bytes.len();
    let mut regions = Vec::new();
    let mut i = 0usize;

    if kind == LanguageKind::Proto {
        return analysis.strings.iter().map(|s| LexRegion {
            span: s.span,
            kind: LexRegionKind::String { is_raw: false },
        }).collect();
    }
    if kind == LanguageKind::Python {
        return analysis
            .python_literal_parts
            .iter()
            .map(|&(span, is_raw)| LexRegion {
                span,
                kind: LexRegionKind::String { is_raw },
            })
            .collect();
    }

    let supports_c_comments = matches!(
        kind,
        LanguageKind::Java | LanguageKind::Go | LanguageKind::GoMod
    );
    let supports_sql_comments = kind == LanguageKind::Sql;
    let supports_hash_comments = matches!(
        kind,
        LanguageKind::Yaml | LanguageKind::Properties | LanguageKind::Toml | LanguageKind::Env
    );
    let supports_xml_comments = kind == LanguageKind::Xml;
    let supports_backtick = matches!(kind, LanguageKind::Go | LanguageKind::Sql);
    let supports_triple_quote = kind == LanguageKind::Java;
    let supports_single_quote = !matches!(
        kind,
        LanguageKind::Json | LanguageKind::Markdown | LanguageKind::PlainText
    );

    while i < n {
        // 1. Java triple-quoted text block `"""..."""`
        if supports_triple_quote
            && i + 2 < n
            && bytes[i] == b'"'
            && bytes[i + 1] == b'"'
            && bytes[i + 2] == b'"'
        {
            let start = i;
            i += 3;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i = advance_escape_end(content, i);
                    continue;
                }
                if i + 2 < n && bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                    i += 3;
                    break;
                }
                i += 1;
            }
            regions.push(LexRegion {
                span: Span::new(start, i),
                kind: LexRegionKind::String { is_raw: false },
            });
            continue;
        }

        // 2. C-style line comment `// ...`
        if supports_c_comments && i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            regions.push(LexRegion {
                span: Span::new(start, i),
                kind: LexRegionKind::Comment { is_block: false },
            });
            continue;
        }

        // 3. C-style or SQL block comment `/* ... */`
        if (supports_c_comments || supports_sql_comments)
            && i + 1 < n
            && bytes[i] == b'/'
            && bytes[i + 1] == b'*'
        {
            let start = i;
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < n {
                i += 2;
            } else {
                i = n;
            }
            regions.push(LexRegion {
                span: Span::new(start, i),
                kind: LexRegionKind::Comment { is_block: true },
            });
            continue;
        }

        // 4. SQL line comment `-- ...`
        if supports_sql_comments && i + 1 < n && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            regions.push(LexRegion {
                span: Span::new(start, i),
                kind: LexRegionKind::Comment { is_block: false },
            });
            continue;
        }

        // 5. XML comment `<!-- ... -->`
        if supports_xml_comments && i + 3 < n && &bytes[i..i + 4] == b"<!--" {
            let start = i;
            i += 4;
            while i + 2 < n && &bytes[i..i + 3] != b"-->" {
                i += 1;
            }
            if i + 2 < n {
                i += 3;
            } else {
                i = n;
            }
            regions.push(LexRegion {
                span: Span::new(start, i),
                kind: LexRegionKind::Comment { is_block: true },
            });
            continue;
        }

        // 6. Hash comment `# ...` (in YAML/TOML/properties/env: ONLY at start of line or after whitespace
        //    so `#` inside unquoted values like `Pr0d#AcMe!P@y9941` is NOT treated as a comment!)
        if supports_hash_comments && bytes[i] == b'#' {
            let at_comment_start = i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b'\r');
            if at_comment_start {
                let start = i;
                i += 1;
                while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
                regions.push(LexRegion {
                    span: Span::new(start, i),
                    kind: LexRegionKind::Comment { is_block: false },
                });
                continue;
            }
        }

        // 7. Go / SQL raw backtick string `` `...` ``
        if supports_backtick && bytes[i] == b'`' {
            let start = i;
            i += 1;
            while i < n && bytes[i] != b'`' {
                i += 1;
            }
            if i < n {
                i += 1;
            }
            regions.push(LexRegion {
                span: Span::new(start, i),
                kind: LexRegionKind::String { is_raw: true },
            });
            continue;
        }

        // 8. Double-quoted string `"..."` (skip in Markdown/PlainText)
        if !matches!(kind, LanguageKind::Markdown | LanguageKind::PlainText) && bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i = advance_escape_end(content, i);
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' && kind != LanguageKind::Xml {
                    // Guard unclosed single-line quote so we never swallow the rest of the file
                    break;
                }
                i += 1;
            }
            regions.push(LexRegion {
                span: Span::new(start, i),
                kind: LexRegionKind::String { is_raw: false },
            });
            continue;
        }

        // 9. Single-quoted string/char literal `'...'`
        if supports_single_quote && bytes[i] == b'\'' {
            let start = i;
            i += 1;
            while i < n {
                if kind == LanguageKind::Sql {
                    // SQL escapes single quotes via `''`
                    if bytes[i] == b'\'' {
                        if i + 1 < n && bytes[i + 1] == b'\'' {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                } else {
                    if bytes[i] == b'\\' && i + 1 < n {
                        i = advance_escape_end(content, i);
                        continue;
                    }
                    if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        break;
                    }
                }
                i += 1;
            }
            regions.push(LexRegion {
                span: Span::new(start, i),
                kind: LexRegionKind::String { is_raw: false },
            });
            continue;
        }

        i += 1;
    }

    regions
}

/// Extract comment spans combining `analysis.comments` (when populated by tree-sitter) with
/// our fallback lexer scanner, while strictly excluding protected compiler directives
/// (such as Go `//go:build`, `// +build`, `//go:embed`, `//go:generate`, `//line`).
fn effective_comments(
    content: &str,
    kind: LanguageKind,
    analysis: &FileAnalysis,
    lex_regions: &[LexRegion],
) -> Vec<CommentSpan> {
    let protected_comment_spans: Vec<Span> = analysis
        .tokens
        .iter()
        .filter(|t| t.kind == SymbolKind::Comment && t.protected)
        .map(|t| t.span)
        .collect();

    let is_protected_directive = |span: Span| -> bool {
        if protected_comment_spans
            .iter()
            .any(|p| p.start <= span.start && span.end <= p.end)
        {
            return true;
        }
        if kind == LanguageKind::Go {
            if let Some(slice) = content.get(span.start..span.end) {
                if lang::is_go_compiler_directive(slice) {
                    return true;
                }
            }
        }
        false
    };

    if !analysis.comments.is_empty() {
        return analysis
            .comments
            .iter()
            .cloned()
            .filter_map(|mut c| {
                c.span.end = c.span.end.min(content.len());
                if !c.is_block {
                    // Tree-sitter line_comment spans on CRLF files may include trailing `\r` or `\n`;
                    // trim line terminators so comment redaction preserves exact CRLF/LF endings.
                    while c.span.end > c.span.start
                        && matches!(content.as_bytes()[c.span.end - 1], b'\r' | b'\n')
                    {
                        c.span.end -= 1;
                    }
                }
                if is_protected_directive(c.span) {
                    None
                } else {
                    Some(c)
                }
            })
            .collect();
    }
    lex_regions
        .iter()
        .filter_map(|r| match r.kind {
            LexRegionKind::Comment { is_block } => {
                if is_protected_directive(r.span) {
                    return None;
                }
                let slice = content.get(r.span.start..r.span.end).unwrap_or("");
                Some(CommentSpan {
                    span: r.span,
                    is_block,
                    is_doc: slice.starts_with("/**"),
                    has_non_ascii: !slice.is_ascii(),
                })
            }
            _ => None,
        })
        .collect()
}

/// Recover comment locations with the same whole-file grammar used for export.
pub(crate) fn restorable_comments(
    content: &str,
    rel_path: &Path,
    kind: LanguageKind,
    config: &Config,
) -> Vec<CommentSpan> {
    let analysis = lang::analyze_file(content, rel_path, config);
    effective_comments(
        content,
        kind,
        &analysis,
        &scan_lex_regions(content, kind, &analysis),
    )
}

/// Extract protected byte spans (protected imports, Maven dependencies, XML DOCTYPE/xmlns,
/// protected `go.mod` requires, and protected Go compiler directives) and protected identifier
/// names for a file.
fn collect_protected_regions_and_idents(
    content: &str,
    kind: LanguageKind,
    analysis: &FileAnalysis,
    lex_regions: &[LexRegion],
    config: &Config,
) -> (Vec<Span>, BTreeSet<String>, BTreeSet<String>) {
    let mut protected_spans: Vec<Span> = analysis
        .structural_spans
        .iter()
        .filter(|(role, _)| role == "Python packaging key")
        .map(|(_, s)| *s)
        .collect();
    let mut protected_idents: BTreeSet<String> = analysis
        .protected_identifiers
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut protected_go_pkgs: BTreeSet<String> = BTreeSet::new();

    // E8: Preserve protected comment directives emitted by analyzers (e.g. Go `//go:build`,
    // `// +build`, `//go:embed`, `//go:generate`, `//line`) verbatim under ALL comment policies.
    for tok in &analysis.tokens {
        if tok.kind == SymbolKind::Comment && tok.protected {
            let mut end = tok.span.end.min(content.len());
            while end > tok.span.start && matches!(content.as_bytes()[end - 1], b'\r' | b'\n') {
                end -= 1;
            }
            protected_spans.push(Span::new(tok.span.start, end));
        }
    }
    if kind == LanguageKind::Go {
        for r in lex_regions {
            if let LexRegionKind::Comment { .. } = r.kind {
                if let Some(slice) = content.get(r.span.start..r.span.end) {
                    if lang::is_go_compiler_directive(slice) {
                        protected_spans.push(r.span);
                    }
                }
            }
        }
    }

    for t in analysis
        .tokens
        .iter()
        .filter(|t| matches!(kind, LanguageKind::Python | LanguageKind::Proto) && t.protected && t.kind != SymbolKind::Comment)
    {
        if !analysis
            .comments
            .iter()
            .any(|c| c.span.start <= t.span.start && t.span.end <= c.span.end)
        {
            protected_spans.push(t.span);
        }
    }
    for imp in &analysis.imports {
        if imp.is_external_protected {
            protected_spans.push(imp.span);
            if kind == LanguageKind::Java {
                if let Some(last) = imp.raw_path.rsplit('.').next() {
                    if last != "*" && !last.is_empty() {
                        protected_idents.insert(last.to_ascii_lowercase());
                    }
                }
            } else if kind == LanguageKind::Go {
                let pkg_name = imp
                    .alias
                    .as_deref()
                    .filter(|a| !a.is_empty() && *a != "_" && *a != ".")
                    .unwrap_or_else(|| {
                        let trimmed = imp.raw_path.trim().trim_matches('"');
                        let last = trimmed.rsplit('/').next().unwrap_or(trimmed);
                        // Strip `.v3` suffix from `yaml.v3` -> `yaml`
                        last.split('.').next().unwrap_or(last)
                    });
                if !pkg_name.is_empty() {
                    protected_go_pkgs.insert(pkg_name.to_string());
                    protected_idents.insert(pkg_name.to_ascii_lowercase());
                }
            }
        }
    }

    match kind {
        LanguageKind::Java => {
            for cap in RE_JAVA_IMPORT_LINE.captures_iter(content) {
                if let (Some(full), Some(path_m)) = (cap.get(0), cap.get(1)) {
                    let raw_path = path_m.as_str();
                    if java::is_protected_java_import(raw_path, config) {
                        protected_spans.push(Span::new(full.start(), full.end()));
                        if let Some(last) = raw_path.rsplit('.').next() {
                            if last != "*" && !last.is_empty() {
                                protected_idents.insert(last.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }
        LanguageKind::Go => {
            for cap in RE_GO_IMPORT_SINGLE.captures_iter(content) {
                if let (Some(full), Some(path_m)) = (cap.get(0), cap.get(2)) {
                    let raw_path = path_m.as_str();
                    if go::is_protected_go_import(raw_path, config) {
                        protected_spans.push(Span::new(full.start(), full.end()));
                        let alias = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                        let pkg = if !alias.is_empty() && alias != "_" && alias != "." {
                            alias
                        } else {
                            let last = raw_path.rsplit('/').next().unwrap_or(raw_path);
                            last.split('.').next().unwrap_or(last)
                        };
                        if !pkg.is_empty() {
                            protected_go_pkgs.insert(pkg.to_string());
                            protected_idents.insert(pkg.to_ascii_lowercase());
                        }
                    }
                }
            }
            for block in RE_GO_IMPORT_BLOCK.captures_iter(content) {
                if let Some(inner) = block.get(1) {
                    let base_offset = inner.start();
                    for cap in RE_GO_IMPORT_ENTRY.captures_iter(inner.as_str()) {
                        if let (Some(full), Some(path_m)) = (cap.get(0), cap.get(2)) {
                            let raw_path = path_m.as_str();
                            if go::is_protected_go_import(raw_path, config) {
                                protected_spans.push(Span::new(
                                    base_offset + full.start(),
                                    base_offset + full.end(),
                                ));
                                let alias = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                                let pkg = if !alias.is_empty() && alias != "_" && alias != "." {
                                    alias
                                } else {
                                    let last = raw_path.rsplit('/').next().unwrap_or(raw_path);
                                    last.split('.').next().unwrap_or(last)
                                };
                                if !pkg.is_empty() {
                                    protected_go_pkgs.insert(pkg.to_string());
                                    protected_idents.insert(pkg.to_ascii_lowercase());
                                }
                            }
                        }
                    }
                }
            }
        }
        LanguageKind::GoMod => {
            for cap in RE_GO_MOD_REQUIRE_LINE.captures_iter(content) {
                if let (Some(full), Some(mod_m)) = (cap.get(0), cap.get(1)) {
                    if go::is_protected_go_import(mod_m.as_str(), config) {
                        protected_spans.push(Span::new(full.start(), full.end()));
                    }
                }
            }
        }
        LanguageKind::Xml => {
            for m in RE_XML_DOCTYPE.find_iter(content) {
                protected_spans.push(Span::new(m.start(), m.end()));
            }
            for m in RE_XML_XMLNS.find_iter(content) {
                protected_spans.push(Span::new(m.start(), m.end()));
            }
            for m in RE_XML_DEP_BLOCK.find_iter(content) {
                let block_str = m.as_str();
                if let Some(cap) = RE_XML_GROUP_ID.captures(block_str) {
                    if let Some(gid) = cap.get(1) {
                        if java::is_protected_maven_group(gid.as_str(), config) {
                            protected_spans.push(Span::new(m.start(), m.end()));
                        }
                    }
                }
            }
        }
        _ => {}
    }

    protected_spans.sort_by_key(|s| (s.start, s.end));
    (protected_spans, protected_idents, protected_go_pkgs)
}

fn span_overlaps_any(start: usize, end: usize, spans: &[Span]) -> bool {
    spans.iter().any(|s| start < s.end && s.start < end)
}

fn is_candidate_business_stem(
    cand: &str,
    file_protected: &BTreeSet<String>,
    config: &Config,
) -> bool {
    if cand.is_empty() {
        return false;
    }
    if config.force_anonymize_stems.contains(cand) {
        return cand.len() >= 2
            && cand
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    }
    if cand.len() < 3 {
        return false;
    }
    if !cand.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    if wordlists::is_protected_word(cand, &config.protected_words)
        || is_extra_tech_protected(cand)
        || wordlists::is_synthetic_fake_stem(cand)
        || is_cosveil_l1_placeholder(cand)
        || is_cosveil_l3_symbol(cand)
        || file_protected.contains(cand)
    {
        return false;
    }
    true
}

/// Extract all ASCII identifier tokens from `text`, skipping escape sequences (`\n`, `\"`, etc.)
/// when `respect_escapes` is true.
fn for_each_ident_token<F: FnMut(usize, usize, &str)>(
    text: &str,
    respect_escapes: bool,
    mut cb: F,
) {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if respect_escapes && bytes[i] == b'\\' && i + 1 < n {
            i = advance_escape_end(text, i);
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            cb(start, i, &text[start..i]);
        } else {
            i += 1;
        }
    }
}

/// Scan repository text files to:
/// 1. Validate `config` (rejecting duplicate/reserved/plural glossary collisions).
/// 2. Register all existing repo tokens in `vault.reserved_repo_tokens` (blocking fake-vs-repo collisions).
/// 3. Register user-pinned mappings from `config.stem_glossary` and `config.force_anonymize_stems`.
/// 4. Discover candidate business stems and allocate deterministic fake stems in `vault`.
///
/// Returns the total number of mapped stems in `vault`.
pub fn discover_repo_vocabulary(
    files: &[(PathBuf, String)],
    config: &Config,
    vault: &mut Vault,
) -> Result<usize> {
    let reserved_words = wordlists::reserved_words_set(&config.protected_words);
    config.validate(&reserved_words)?;

    let forbidden_fakes = build_forbidden_fakes(config);
    let pool = wordlists::synthetic_fake_stem_pool();

    // Pass 1: Register EVERY existing repo token (from paths + contents) into `vault.reserved_repo_tokens`
    // so generated fake stems can NEVER collide with any pre-existing identifier in the codebase.
    let mut repo_tokens: BTreeSet<String> = BTreeSet::new();
    let mut observed_plurals: BTreeMap<String, String> = BTreeMap::new();
    let mut discovered_stems: BTreeSet<String> = BTreeSet::new();

    for (rel_path, content) in files {
        if config.should_ignore(rel_path) {
            continue;
        }

        // Register all path tokens
        let norm_path = normalize_rel_path(rel_path);
        for_each_ident_token(&norm_path, false, |_, _, token| {
            repo_tokens.insert(token.to_ascii_lowercase());
        });
        for seg in stemmer::split_identifier(&norm_path) {
            let raw_lower = seg.raw.to_ascii_lowercase();
            repo_tokens.insert(raw_lower.clone());
            repo_tokens.insert(seg.normalized.clone());
        }

        // E5: Register any pre-existing L1-placeholder-shaped literals (e.g. TEST-NET IPs,
        // `.example.test`, `@example.invalid`) so newly allocated L1 placeholders never collide.
        vault.register_repo_text_l1_guards(content);

        // Register all content identifier tokens
        for_each_ident_token(content, false, |_, _, tok| {
            let tok_lower = tok.to_ascii_lowercase();
            repo_tokens.insert(tok_lower);
            for seg in stemmer::split_identifier(tok) {
                repo_tokens.insert(seg.raw.to_ascii_lowercase());
                repo_tokens.insert(seg.normalized);
            }
        });
    }

    vault.register_repo_tokens(&repo_tokens);

    // Pass 2: Analyze files and collect candidate business stems + observed plural forms.
    for (rel_path, content) in files {
        if config.should_ignore(rel_path) {
            continue;
        }
        let kind = LanguageKind::from_path(rel_path);
        if kind == LanguageKind::Binary {
            continue;
        }

        let analysis = lang::analyze_file(content, rel_path, config);
        let lex_regions = scan_lex_regions(content, kind, &analysis);
        let comments = effective_comments(content, kind, &analysis, &lex_regions);
        let (protected_spans, file_protected, _protected_go_pkgs) =
            collect_protected_regions_and_idents(content, kind, &analysis, &lex_regions, config);
        let l1_matches = l1::detect_for_kind(content, config, kind);

        let mut excluded_spans: Vec<Span> = Vec::new();
        for m in &l1_matches {
            excluded_spans.push(m.span);
        }
        for c in &comments {
            excluded_spans.push(c.span);
        }
        for sp in &protected_spans {
            excluded_spans.push(*sp);
        }

        // 2a. Path segments (directories + filename stem without extension)
        let norm_path = normalize_rel_path(rel_path);
        let path_parts: Vec<&str> = norm_path.split('/').collect();
        for (idx, part) in path_parts.iter().enumerate() {
            let effective_part = if idx + 1 == path_parts.len() {
                if part.starts_with('.') {
                    ""
                } else {
                    part.rsplit_once('.').map_or(*part, |(stem, _)| stem)
                }
            } else {
                *part
            };
            for seg in stemmer::split_identifier(effective_part) {
                if seg.is_plural {
                    let raw_lower = seg.raw.to_ascii_lowercase();
                    if raw_lower != seg.normalized {
                        observed_plurals
                            .entry(seg.normalized.clone())
                            .or_insert(raw_lower);
                    }
                }
                if is_candidate_business_stem(&seg.normalized, &file_protected, config) {
                    discovered_stems.insert(seg.normalized);
                }
            }
        }

        // 2b. Candidate stems reported by `LanguageAnalyzer`
        for raw_cand in &analysis.candidate_stems {
            let lower = raw_cand.trim().to_ascii_lowercase();
            let (sing, was_plural) = stemmer::singularize(&lower);
            if was_plural && lower != sing {
                observed_plurals.entry(sing.clone()).or_insert(lower);
            }
            if is_candidate_business_stem(&sing, &file_protected, config) {
                discovered_stems.insert(sing);
            }
        }

        // Skip auto-discovering arbitrary English prose words from Markdown / PlainText
        if matches!(kind, LanguageKind::Markdown | LanguageKind::PlainText) {
            continue;
        }

        // 2c. Scan code/config tokens outside L1/comment/protected spans
        if kind == LanguageKind::GoMod {
            // Only extract business stems from the `module` declaration path (after L1 domain)
            for cap in RE_GO_MOD_MODULE.captures_iter(content) {
                if let Some(mod_m) = cap.get(1) {
                    let mod_path = mod_m.as_str();
                    let mod_start = mod_m.start();
                    // Split by '/' and skip any segment overlapped by L1 (e.g. `git.acme-corp.internal`)
                    let mut offset = 0usize;
                    for part in mod_path.split('/') {
                        let p_start = mod_start + offset;
                        let p_end = p_start + part.len();
                        offset += part.len() + 1;
                        if span_overlaps_any(p_start, p_end, &excluded_spans) {
                            continue;
                        }
                        for seg in stemmer::split_identifier(part) {
                            if seg.is_plural {
                                let rl = seg.raw.to_ascii_lowercase();
                                if rl != seg.normalized {
                                    observed_plurals.entry(seg.normalized.clone()).or_insert(rl);
                                }
                            }
                            if is_candidate_business_stem(&seg.normalized, &file_protected, config)
                            {
                                discovered_stems.insert(seg.normalized);
                            }
                        }
                    }
                }
            }
            continue;
        }

        // Build string span list so we skip escape sequences inside quoted strings
        let string_spans: Vec<(Span, bool)> = lex_regions
            .iter()
            .filter_map(|r| match r.kind {
                LexRegionKind::String { is_raw } => Some((r.span, is_raw)),
                _ => None,
            })
            .collect();

        // Scan tokens across content, checking exclusion spans
        for_each_ident_token(content, false, |tok_start, tok_end, tok| {
            if span_overlaps_any(tok_start, tok_end, &excluded_spans) {
                return;
            }
            // Skip XML element tag names (`<tagName` or `</tagName>`)
            if kind == LanguageKind::Xml && tok_start > 0 {
                let prev = content.as_bytes()[tok_start - 1];
                if prev == b'<' || prev == b'/' {
                    return;
                }
            }
            // If inside a non-raw string literal and preceded by `\`, skip escape char prefix
            if tok_start > 0 && content.as_bytes()[tok_start - 1] == b'\\' {
                let in_non_raw_str = string_spans
                    .iter()
                    .any(|(sp, is_raw)| !*is_raw && tok_start >= sp.start && tok_end <= sp.end);
                if in_non_raw_str {
                    let rest = &tok[1..];
                    for seg in stemmer::split_identifier(rest) {
                        if seg.is_plural {
                            let rl = seg.raw.to_ascii_lowercase();
                            if rl != seg.normalized {
                                observed_plurals.entry(seg.normalized.clone()).or_insert(rl);
                            }
                        }
                        if is_candidate_business_stem(&seg.normalized, &file_protected, config) {
                            discovered_stems.insert(seg.normalized);
                        }
                    }
                    return;
                }
            }

            // Skip full token if protected identifier in this file
            if file_protected.contains(&tok.to_ascii_lowercase()) {
                return;
            }

            for seg in stemmer::split_identifier(tok) {
                if seg.is_plural {
                    let rl = seg.raw.to_ascii_lowercase();
                    if rl != seg.normalized {
                        observed_plurals.entry(seg.normalized.clone()).or_insert(rl);
                    }
                }
                if is_candidate_business_stem(&seg.normalized, &file_protected, config) {
                    discovered_stems.insert(seg.normalized);
                }
            }
        });
    }

    // Pass 3: Register pinned glossary stems first (deterministic BTreeMap order).
    for (orig_raw, fake_raw) in &config.stem_glossary {
        let orig_lower = orig_raw.trim().to_ascii_lowercase();
        let (orig_sing, was_plural) = stemmer::singularize(&orig_lower);
        let obs_pl = if was_plural && orig_lower != orig_sing {
            Some(orig_lower.as_str())
        } else {
            observed_plurals.get(&orig_sing).map(|s| s.as_str())
        };
        vault.register_pinned_stem(&orig_sing, fake_raw, obs_pl, &reserved_words)?;
    }

    // Pass 4: Register forced stems from `config.force_anonymize_stems`.
    for forced in &config.force_anonymize_stems {
        let lower = forced.trim().to_ascii_lowercase();
        let (sing, was_plural) = stemmer::singularize(&lower);
        let obs_pl = if was_plural && lower != sing {
            Some(lower.as_str())
        } else {
            observed_plurals.get(&sing).map(|s| s.as_str())
        };
        if !sing.is_empty() {
            vault.get_or_create_stem(&sing, obs_pl, pool, &forbidden_fakes)?;
        }
    }

    // Pass 5: Allocate deterministic fake stems for all discovered business stems (sorted BTreeSet).
    for stem in discovered_stems {
        let obs_pl = observed_plurals.get(&stem).map(|s| s.as_str());
        vault.get_or_create_stem(&stem, obs_pl, pool, &forbidden_fakes)?;
    }

    // Also attach any newly observed plurals onto already-registered stems.
    for (sing, pl) in &observed_plurals {
        vault.record_original_plural(sing, pl);
    }

    Ok(vault.stems.len())
}

/// Compute the shadow relative POSIX path for a file, synchronizing Java package dirs &
/// primary public class filenames, Go package dirs/filenames, and config filenames.
pub fn map_file_path(
    original_rel_path: &str,
    kind: LanguageKind,
    analysis: &FileAnalysis,
    level: AnonymizationLevel,
    vault: &mut Vault,
    _config: &Config,
) -> Result<String> {
    map_indexed_path(original_rel_path, kind, analysis, level, vault, None)
}

pub(crate) fn map_indexed_path(
    original_rel_path: &str,
    kind: LanguageKind,
    analysis: &FileAnalysis,
    level: AnonymizationLevel,
    vault: &mut Vault,
    plan: Option<&FilePlan>,
) -> Result<String> {
    let norm = normalize_rel_path(Path::new(original_rel_path));
    if norm.is_empty() {
        return Ok(norm);
    }

    if level == AnonymizationLevel::L1 {
        // L1 leaves paths unchanged; do NOT record identity mappings into `vault.paths` so
        // exporting the same initialized repo at L1 then L2/L3 never causes a path collision
        // (per-export path records live in `ShadowExportState`).
        return Ok(norm);
    }

    // Record synchronized package mapping if present
    if let Some(ref pkg) = analysis.package_name {
        if !pkg.is_empty() {
            let mapped_pkg = if let Some(indexed) = plan.and_then(|p| p.java_package.as_ref()) {
                indexed.clone()
            } else if kind == LanguageKind::Go {
                stemmer::forward_map_identifier(pkg, vault, false).to_ascii_lowercase()
            } else {
                pkg.split('.')
                    .map(|seg| stemmer::forward_map_identifier(seg, vault, false))
                    .collect::<Vec<_>>()
                    .join(".")
            };
            let _ = vault.record_package_mapping(pkg, &mapped_pkg);
        }
    }

    let parts: Vec<&str> = norm.split('/').collect();
    // Conventional Java source roots end with the declared package directories.
    // Leave arbitrary parent folders on the usual L2 path policy.
    let package_dirs = plan
        .and_then(|p| p.java_package.as_deref())
        .and_then(|mapped| {
            let original: Vec<_> = analysis.package_name.as_deref()?.split('.').collect();
            let dirs = &parts[..parts.len() - 1];
            if dirs.ends_with(&original) {
                Some((dirs.len() - original.len(), mapped.split('.').collect::<Vec<_>>()))
            } else {
                None
            }
        });
    let mut mapped_parts: Vec<String> = Vec::with_capacity(parts.len());

    for (idx, part) in parts.iter().enumerate() {
        let is_filename = idx + 1 == parts.len();
        if !is_filename {
            let pkg_part = package_dirs.as_ref()
                .and_then(|(start, names)| names.get(idx.checked_sub(*start)?));
            mapped_parts.push(pkg_part.map_or_else(
                || stemmer::forward_map_identifier(part, vault, false),
                |s| s.to_string(),
            ));
        } else if part.starts_with('.')
            || matches!(*part, "pyproject.toml" | "setup.cfg" | "setup.py" | "requirements.txt")
            || (kind == LanguageKind::Python
                && matches!(
                    *part,
                    "__init__.py" | "__main__.py" | "__init__.pyi" | "__main__.pyi"
                ))
        {
            // Preserve package entrypoints, packaging manifests and dotfiles (`.gitignore`, `.env`, `.env.prod`)
            mapped_parts.push((*part).to_string());
        } else if let Some((file_stem, ext)) = part.rsplit_once('.') {
            let mapped_stem = plan.and_then(|p| p.filename.clone())
                .unwrap_or_else(|| stemmer::forward_map_identifier(file_stem, vault, false));
            mapped_parts.push(format!("{}.{}", mapped_stem, ext));
        } else {
            mapped_parts.push(stemmer::forward_map_identifier(part, vault, false));
        }
    }

    let shadow_rel = mapped_parts.join("/");
    vault.record_path_mapping(&norm, &shadow_rel)?;
    Ok(shadow_rel)
}

/// Reverse-map a shadow relative POSIX path back to its original repository path.
/// Uses `state` / `vault.paths` for previously exported files and reverse stem/package mapping
/// for newly AI-created files (e.g. `src/main/java/com/<org>/<dom>/util/<Dom>AuditHelper.java`).
pub fn reverse_map_file_path(
    shadow_rel_path: &str,
    vault: &Vault,
    state: Option<&ShadowExportState>,
) -> String {
    let norm = normalize_rel_path(Path::new(shadow_rel_path));
    if norm.is_empty() {
        return norm;
    }

    if let Some(st) = state {
        if let Some(orig) = st.original_for_shadow(&norm) {
            return orig.to_string();
        }
        // E10: Export-level isolation — L1 exports NEVER rename files/directories, so an
        // unrecorded newly added file in an L1 shadow MUST keep its normalized relative path
        // verbatim and NEVER consult L2 `vault.paths` or `vault.stems` from an earlier export!
        if st.level == AnonymizationLevel::L1 {
            return norm;
        }
    }
    // The cache describes the latest export, which need not be this shadow.
    if state.is_none() {
        if let Some(orig) = vault.paths.get_reverse(&norm) {
            return orig.to_string();
        }
    }

    // Newly AI-created file: reverse-map each directory segment and filename stem (preserving extension).
    let parts: Vec<&str> = norm.split('/').collect();
    let mut restored_parts: Vec<String> = Vec::with_capacity(parts.len());

    for (idx, part) in parts.iter().enumerate() {
        let is_filename = idx + 1 == parts.len();
        if !is_filename {
            restored_parts.push(stemmer::reverse_map_identifier(part, vault, false));
        } else if parts[..idx].ends_with(&["META-INF", "services"]) {
            // ServiceLoader uses the binary interface name as the entire filename.
            // Its last dotted segment is a type, not an extension.
            let l3 = state.map_or(true, |s| s.level == AnonymizationLevel::L3);
            restored_parts.push(reverse_identifier(part, l3, vault, false));
        } else if part.starts_with('.') {
            restored_parts.push((*part).to_string());
        } else if let Some((file_stem, ext)) = part.rsplit_once('.') {
            let l3 = state.map_or(true, |s| s.level == AnonymizationLevel::L3);
            let restored_stem = reverse_identifier(file_stem, l3, vault, false);
            restored_parts.push(format!("{}.{}", restored_stem, ext));
        } else {
            restored_parts.push(stemmer::reverse_map_identifier(part, vault, false));
        }
    }

    restored_parts.join("/")
}

/// Render a syntax-safe, audit-clean ASCII comment placeholder preserving exact line count
/// and exact `\r\n` / `\n` line breaks inside multi-line block comments.
fn redact_comment_preserve_lines(raw_comment: &str, kind: LanguageKind, is_block: bool) -> String {
    let line_breaks: Vec<&str> = collect_line_breaks(raw_comment);
    let num_breaks = line_breaks.len();
    if kind == LanguageKind::Python && is_block {
        // Only parser-confirmed docstring expressions arrive here. Use one canonical
        // string delimiter even for raw/single-quoted originals; keep every line break.
        return format!("\"\"\"[comment]{}\"\"\"", line_breaks.concat());
    }

    if !is_block || num_breaks == 0 {
        return match kind {
            LanguageKind::Xml => "<!-- [comment] -->".to_string(),
            LanguageKind::Sql => {
                if raw_comment.starts_with("/*") {
                    "/* [comment] */".to_string()
                } else {
                    "-- [comment]".to_string()
                }
            }
            LanguageKind::Yaml
            | LanguageKind::Properties
            | LanguageKind::Toml
            | LanguageKind::Python
            | LanguageKind::Env => "# [comment]".to_string(),
            _ => {
                if raw_comment.starts_with("/*") {
                    "/* [comment] */".to_string()
                } else {
                    "// [comment]".to_string()
                }
            }
        };
    }

    // Multi-line block comment (`/* ... */` or `<!-- ... -->`): keep exact same line count!
    let mut out = String::new();
    match kind {
        LanguageKind::Xml => {
            out.push_str("<!-- [comment]");
            for (idx, br) in line_breaks.iter().enumerate() {
                out.push_str(br);
                if idx + 1 == num_breaks {
                    out.push_str("-->");
                }
            }
        }
        _ => {
            out.push_str("/* [comment]");
            for (idx, br) in line_breaks.iter().enumerate() {
                out.push_str(br);
                if idx + 1 == num_breaks {
                    out.push_str(" */");
                } else {
                    out.push_str(" *");
                }
            }
        }
    }
    out
}

fn collect_line_breaks(s: &str) -> Vec<&'static str> {
    let bytes = s.as_bytes();
    let mut breaks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            breaks.push("\r\n");
            i += 2;
        } else if bytes[i] == b'\n' {
            breaks.push("\n");
            i += 1;
        } else {
            i += 1;
        }
    }
    breaks
}

/// Collect eligible file-local / internal symbols for L3 obfuscation in Java and Go,
/// registering deterministic visibility-preserving (`CvSym*`/`cvSym*`) mappings in `vault`.
///
/// Safety invariants:
/// - **Java**: NEVER obfuscates class fields, constants, types, constructors, annotations, or
///   non-private methods, AND excludes any local/parameter identifier that shadows a field or
///   non-private member in the same file (preserving MyBatis XML / JSON field sync!).
/// - **Go**: Obfuscates ONLY function-local (`Visibility::Private`) variables/parameters that do
///   not shadow any struct field or package-level symbol, ensuring multi-file Go packages always
///   compile cleanly under `go build ./...`.
fn build_l3_symbol_map(
    content: &str,
    kind: LanguageKind,
    analysis: &FileAnalysis,
    protected_idents: &BTreeSet<String>,
    skip_l3: &BTreeSet<String>,
    vault: &mut Vault,
    config: &Config,
) -> Result<BTreeMap<String, String>> {
    // Collect every symbol in this file that MUST NOT be clobbered by file-local L3 renaming
    // (fields, constants, types, constructors, package-level Go decls, non-private Java methods).
    let mut non_obfuscatable: BTreeSet<String> = BTreeSet::new();
    if let Some(ref pub_type) = analysis.public_type_name {
        non_obfuscatable.insert(pub_type.clone());
    }
    for tok in &analysis.tokens {
        let must_keep = match kind {
            LanguageKind::Java => {
                matches!(
                    tok.kind,
                    SymbolKind::FieldDecl
                        | SymbolKind::ConstantDecl
                        | SymbolKind::ClassDecl
                        | SymbolKind::InterfaceDecl
                        | SymbolKind::StructDecl
                        | SymbolKind::EnumDecl
                        | SymbolKind::TypeDecl
                        | SymbolKind::ConstructorDecl
                        | SymbolKind::Package
                        | SymbolKind::Import
                        | SymbolKind::Annotation
                ) || (matches!(tok.kind, SymbolKind::MethodDecl | SymbolKind::FunctionDecl)
                    && tok.visibility != Visibility::Private)
            }
            LanguageKind::Go => {
                matches!(
                    tok.kind,
                    SymbolKind::ConstantDecl
                        | SymbolKind::StructDecl
                        | SymbolKind::InterfaceDecl
                        | SymbolKind::TypeDecl
                        | SymbolKind::FunctionDecl
                        | SymbolKind::MethodDecl
                        | SymbolKind::Package
                        | SymbolKind::Import
                ) || (tok.kind == SymbolKind::VariableDecl && tok.visibility != Visibility::Private)
            }
            _ => true,
        };
        if must_keep {
            non_obfuscatable.insert(tok.text.trim().to_string());
        }
    }

    let mut candidates: BTreeSet<String> = BTreeSet::new();

    if !analysis.local_symbols.is_empty() {
        for sym in &analysis.local_symbols {
            if sym.protected {
                continue;
            }
            if kind == LanguageKind::Java {
                let eligible_kind = matches!(
                    sym.kind,
                    SymbolKind::MethodDecl | SymbolKind::VariableDecl | SymbolKind::ParameterDecl
                );
                if !eligible_kind || sym.visibility != Visibility::Private {
                    continue;
                }
            } else if kind == LanguageKind::Go {
                // Only strictly function-local (`Visibility::Private`) variables/parameters in Go
                // so multi-file packages referencing package-level (`Visibility::Internal`) symbols
                // always compile cleanly under `go build ./...`.
                let eligible_kind = matches!(
                    sym.kind,
                    SymbolKind::VariableDecl | SymbolKind::ParameterDecl
                );
                if !eligible_kind || sym.visibility != Visibility::Private {
                    continue;
                }
            } else {
                continue;
            }

            let name = sym.text.trim();
            if !non_obfuscatable.contains(name)
                && is_l3_eligible_ident(name, protected_idents, config)
            {
                candidates.insert(name.to_string());
            }
        }
    } else if kind == LanguageKind::Java {
        // Fallback regex extraction only for Java private helper methods when AST local_symbols is empty.
        for cap in RE_JAVA_PRIVATE_DECL.captures_iter(content) {
            if let Some(m) = cap.get(1) {
                let name = m.as_str();
                if !non_obfuscatable.contains(name)
                    && is_l3_eligible_ident(name, protected_idents, config)
                {
                    candidates.insert(name.to_string());
                }
            }
        }
    }

    // No L3 names to allocate: do not rebuild the reserved vocabulary for this file.
    candidates.retain(|name| !skip_l3.contains(name));
    let mut map = BTreeMap::new();
    if candidates.is_empty() {
        return Ok(map);
    }
    let forbidden = build_forbidden_fakes(config);
    for orig in candidates {
        let is_exported_upper = orig
            .chars()
            .next()
            .map_or(false, |c| c.is_ascii_uppercase());
        let l3 = vault.get_or_create_l3_symbol(&orig, is_exported_upper, &forbidden)?;
        map.insert(orig, l3);
    }
    Ok(map)
}

fn is_l3_eligible_ident(name: &str, protected_idents: &BTreeSet<String>, config: &Config) -> bool {
    if name.len() <= 2 {
        return false;
    }
    if matches!(
        name,
        "main" | "init" | "String" | "Error" | "Close" | "Read" | "Write"
    ) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if protected_idents.contains(&lower)
        || wordlists::is_protected_word(&lower, &config.protected_words)
        || is_extra_tech_protected(&lower)
        || is_cosveil_l1_placeholder(name)
        || is_cosveil_l3_symbol(name)
    {
        return false;
    }
    true
}

/// Forward-map identifier tokens inside a text slice while preserving L1 placeholders,
/// protected identifiers, Go stdlib package selectors, AST member-access selectors (E7),
/// XML tag names, and escape sequences.
#[allow(clippy::too_many_arguments)]
fn forward_map_slice(
    slice: &str,
    base_offset: usize,
    kind: LanguageKind,
    respect_escapes: bool,
    allow_l3: bool,
    protected_idents: &BTreeSet<String>,
    protected_go_pkgs: &BTreeSet<String>,
    l3_map: &BTreeMap<String, String>,
    member_selector_spans: &BTreeSet<Span>,
    l1_spans: &[Span],
    sql_keywords: &BTreeSet<Span>,
    plan: Option<&FilePlan>,
    vault: &Vault,
) -> String {
    if slice.is_empty() {
        return String::new();
    }

    let preserve_go_vis = kind == LanguageKind::Go && allow_l3;
    let bytes = slice.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut prev_go_pkg_protected = false;
    let mut prev_non_ws_dot = false;

    while i < n {
        let abs_pos = base_offset + i;

        // If we are at the start of an L1 placeholder span, copy it verbatim!
        if let Some(l1_sp) = l1_spans.iter().find(|sp| sp.start == abs_pos) {
            let rel_end = (l1_sp.end - base_offset).min(n);
            out.push_str(&slice[i..rel_end]);
            i = rel_end;
            prev_go_pkg_protected = false;
            prev_non_ws_dot = false;
            continue;
        }

        // Preserve escape sequences inside non-raw quoted strings (`\"`, `\n`, `\t`, `\\`, `\uXXXX`)
        if respect_escapes && bytes[i] == b'\\' && i + 1 < n {
            let esc_end = advance_escape_end(slice, i);
            out.push_str(&slice[i..esc_end]);
            i = esc_end;
            prev_go_pkg_protected = false;
            prev_non_ws_dot = false;
            continue;
        }

        // Handle identifier run `[A-Za-z_][A-Za-z0-9_]*`
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                // Stop if an L1 placeholder begins mid-scan
                if l1_spans.iter().any(|sp| sp.start == base_offset + i) {
                    break;
                }
                i += 1;
            }
            let tok = &slice[start..i];
            let tok_abs_span = Span::new(base_offset + start, base_offset + i);

            // Skip XML element tag names (`<tagName`, `</tagName>`)
            let is_xml_tag_name = kind == LanguageKind::Xml
                && allow_l3
                && start > 0
                && (bytes[start - 1] == b'<' || bytes[start - 1] == b'/');

            // Go stdlib/third-party member selector (`http.ResponseWriter`, `yaml.Unmarshal`)
            let is_go_protected_member =
                kind == LanguageKind::Go && allow_l3 && prev_go_pkg_protected;

            // E7: NEVER apply local-variable L3 renames to member-access selectors (`a.zorbix`,
            // `a.helper()`, `A::foo`, `A{zorbix: zorbix}`) — fall through to clean L2 mapping!
            let is_member_selector = member_selector_spans.contains(&tok_abs_span)
                || (member_selector_spans.is_empty() && prev_non_ws_dot);

            let tok_lower = tok.to_ascii_lowercase();

            // The analyzer resolves SQL roles. A global word exemption would also
            // exempt same-spelling project names outside the SQL context.
            if let Some(replacement) = plan.and_then(|p| p.tokens.get(&tok_abs_span)) {
                out.push_str(replacement);
            } else if (kind == LanguageKind::Python && lang::python::reserved(tok))
                || sql_keywords.contains(&tok_abs_span)
                || is_xml_tag_name
                || is_go_protected_member
                || is_cosveil_l1_placeholder(tok)
                || is_cosveil_l3_symbol(tok)
                || (allow_l3 && protected_idents.contains(&tok_lower))
            {
                out.push_str(tok);
            } else if allow_l3 && !is_member_selector && l3_map.contains_key(tok) {
                out.push_str(&l3_map[tok]);
            } else {
                let mapped = stemmer::forward_map_identifier(tok, vault, preserve_go_vis);
                out.push_str(&mapped);
            }

            // Track if this token was a protected Go package name before `.`
            prev_go_pkg_protected =
                kind == LanguageKind::Go && allow_l3 && protected_go_pkgs.contains(tok);
            prev_non_ws_dot = false;
        } else {
            let ch = slice[i..].chars().next().unwrap();
            let ch_len = ch.len_utf8();
            out.push(ch);
            if ch == '.' {
                prev_non_ws_dot = true;
            } else if !ch.is_ascii_whitespace() {
                prev_go_pkg_protected = false;
                prev_non_ws_dot = false;
            }
            i += ch_len;
        }
    }

    out
}

/// Apply comment redaction ONLY (used if L1 is explicitly paired with RedactNonAscii / Strip).
fn apply_comments_only(
    content: &str,
    kind: LanguageKind,
    analysis: &FileAnalysis,
    comment_policy: EffectiveCommentPolicy,
) -> String {
    if comment_policy == EffectiveCommentPolicy::Keep {
        return content.to_string();
    }
    let lex_regions = scan_lex_regions(content, kind, analysis);
    let comments = effective_comments(content, kind, analysis, &lex_regions);
    if comments.is_empty() {
        return content.to_string();
    }
    let mut out = String::with_capacity(content.len());
    let mut cursor = 0usize;
    for c in comments {
        if c.span.start < cursor || c.span.end > content.len() {
            continue;
        }
        let should_redact = match comment_policy {
            EffectiveCommentPolicy::Keep => false,
            EffectiveCommentPolicy::RedactNonAscii => c.has_non_ascii,
            EffectiveCommentPolicy::Strip => true,
        };
        if should_redact {
            out.push_str(&content[cursor..c.span.start]);
            let raw = &content[c.span.start..c.span.end];
            out.push_str(&redact_comment_preserve_lines(raw, kind, c.is_block));
            cursor = c.span.end;
        }
    }
    out.push_str(&content[cursor..]);
    out
}

/// Anonymize a single UTF-8 file's content at the requested [`AnonymizationLevel`] and
/// [`EffectiveCommentPolicy`].
pub fn anonymize_content(
    content: &str,
    rel_path: &Path,
    kind: LanguageKind,
    level: AnonymizationLevel,
    comment_policy: EffectiveCommentPolicy,
    vault: &mut Vault,
    config: &Config,
) -> Result<String> {
    if kind == LanguageKind::Python && level != AnonymizationLevel::L1 {
        let files = [(rel_path.to_owned(), content.to_owned())];
        let plan = crate::l3::python_plan(&files, config, vault, level == AnonymizationLevel::L3)?;
        return anonymize_indexed(
            content,
            rel_path,
            kind,
            level,
            comment_policy,
            vault,
            config,
            plan.get(rel_path),
        );
    }
    anonymize_indexed(
        content,
        rel_path,
        kind,
        level,
        comment_policy,
        vault,
        config,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn anonymize_indexed(
    content: &str,
    rel_path: &Path,
    kind: LanguageKind,
    level: AnonymizationLevel,
    comment_policy: EffectiveCommentPolicy,
    vault: &mut Vault,
    config: &Config,
    plan: Option<&FilePlan>,
) -> Result<String> {
    if content.is_empty() || kind == LanguageKind::Binary {
        return Ok(content.to_string());
    }

    // Step 1: Deterministic L1 masking (secrets, passwords, JWT, AWS, PEM, IPs, domains, emails, paths)
    if kind == LanguageKind::Json
        && l1::structured_fields(content).iter().any(|f| {
            f.numeric
                && if f.password {
                    config.l1.mask_passwords
                } else {
                    config.l1.mask_secrets
                }
        })
    {
        return Err(crate::types::CosveilError::Config(format!("cannot reversibly mask a numeric JSON credential in '{}': use a string secret reference or exclude the file", rel_path.display())));
    }
    let after_l1 = l1::mask_for_kind(content, vault, config, kind)?;

    if level == AnonymizationLevel::L1 {
        if comment_policy == EffectiveCommentPolicy::Keep {
            return Ok(after_l1);
        }
        let analysis = lang::analyze_file(&after_l1, rel_path, config);
        return Ok(apply_comments_only(
            &after_l1,
            kind,
            &analysis,
            comment_policy,
        ));
    }

    // Step 2: Static analysis + lex regions + protected regions on `after_l1`
    let analysis = lang::analyze_file(&after_l1, rel_path, config);
    let lex_regions = scan_lex_regions(&after_l1, kind, &analysis);
    let comments = effective_comments(&after_l1, kind, &analysis, &lex_regions);
    let (mut protected_spans, protected_idents, protected_go_pkgs) =
        collect_protected_regions_and_idents(&after_l1, kind, &analysis, &lex_regions, config);
    if let Some(plan) = plan.filter(|_| kind == LanguageKind::Python && analysis.python_syntax_valid) {
        // The single-file analyzer assumes a stdlib-looking import and its
        // selectors are external. A complete repository plan can prove a local
        // module or a dataclass keyword instead. Only open spans where it
        // actually supplies a different spelling; other protection is unchanged.
        protected_spans.retain(|s| !plan.tokens.range(Span::new(s.start, s.start)..)
            .take_while(|(t, _)| t.start < s.end)
            .any(|(t, value)| t.end <= s.end && value != &after_l1[t.start..t.end]));
    }

    // Record L1 placeholder spans so L2/L3 never touch placeholders
    let l1_spans: Vec<Span> = l1::find_l1_placeholder_spans(&after_l1, vault)
        .into_iter()
        .map(|(sp, _)| sp)
        .collect();

    // Record Java package mapping if found
    if kind == LanguageKind::Java {
        if let Some(cap) = RE_JAVA_PACKAGE_LINE.captures(&after_l1) {
            if let Some(m) = cap.get(1) {
                let orig_pkg = m.as_str();
                let mapped_pkg = plan.and_then(|p| p.java_package.clone()).unwrap_or_else(|| orig_pkg
                    .split('.')
                    .map(|seg| stemmer::forward_map_identifier(seg, vault, false))
                    .collect::<Vec<_>>()
                    .join("."));
                let _ = vault.record_package_mapping(orig_pkg, &mapped_pkg);
            }
        }
    }

    // Step 3: Build L3 symbol map & AST member-selector spans (E7) if `level == L3`
    let (l3_map, member_selector_spans) = if level == AnonymizationLevel::L3 {
        let (selectors, mut skip_l3) = if kind == LanguageKind::Go {
            let (mut spans, ambiguous) = lang::go::go_key_bindings(&after_l1);
            // Fields and locals have separate namespaces. Guard the field declaration
            // as well as selector/key spans, not every use of a same-spelled local.
            spans.extend(
                analysis
                    .tokens
                    .iter()
                    .filter(|t| t.kind == SymbolKind::FieldDecl)
                    .map(|t| t.span),
            );
            (spans, ambiguous)
        } else {
            (
                lang::collect_member_selector_spans(&after_l1, kind),
                BTreeSet::new(),
            )
        };
        // A private method can be called on another instance of the declaring class.
        // Without receiver type resolution, keep both declaration and qualified uses at L2.
        if kind == LanguageKind::Java {
            let excluded: BTreeSet<&str> = selectors
                .iter()
                .map(|s| &after_l1[s.start..s.end])
                .collect();
            for method in analysis
                .local_symbols
                .iter()
                .filter(|s| s.kind == SymbolKind::MethodDecl)
            {
                if excluded.contains(method.text.as_str()) {
                    skip_l3.insert(method.text.clone());
                }
            }
        }
        if let Some(p) = plan {
            skip_l3.extend(p.no_locals.iter().cloned());
        }
        let map = build_l3_symbol_map(
            &after_l1,
            kind,
            &analysis,
            &protected_idents,
            &skip_l3,
            vault,
            config,
        )?;
        (map, selectors)
    } else {
        (BTreeMap::new(), BTreeSet::new())
    };

    // Step 4: Build sorted non-overlapping special segments:
    // Protected regions > Comments > Strings > Everything else (code/config)
    #[derive(Debug, Clone, Copy)]
    enum SegKind {
        Protected,
        Comment { is_block: bool, has_non_ascii: bool },
        String { is_raw: bool },
    }
    let mut special: Vec<(Span, SegKind)> = Vec::new();

    for sp in &protected_spans {
        special.push((*sp, SegKind::Protected));
    }
    for c in &comments {
        if !span_overlaps_any(c.span.start, c.span.end, &protected_spans) {
            special.push((
                c.span,
                SegKind::Comment {
                    is_block: c.is_block,
                    has_non_ascii: c.has_non_ascii,
                },
            ));
        }
    }
    for r in &lex_regions {
        if let LexRegionKind::String { is_raw } = r.kind {
            let overlaps = special
                .iter()
                .any(|(sp, _)| r.span.start < sp.end && sp.start < r.span.end);
            if !overlaps {
                special.push((r.span, SegKind::String { is_raw }));
            }
        }
    }

    special.sort_by_key(|(sp, _)| (sp.start, sp.end));

    // Deduplicate any overlapping spans deterministically (keeping earlier/outer span)
    let mut clean_special: Vec<(Span, SegKind)> = Vec::new();
    let mut last_end = 0usize;
    for (sp, sk) in special {
        if sp.start >= last_end && sp.end <= after_l1.len() {
            clean_special.push((sp, sk));
            last_end = sp.end;
        }
    }

    // Step 5: Single-pass rewrite preserving exact line endings and syntax
    let mut out = String::with_capacity(after_l1.len());
    let mut cursor = 0usize;

    for (sp, sk) in clean_special {
        if sp.start > cursor {
            let code_chunk = &after_l1[cursor..sp.start];
            out.push_str(&forward_map_slice(
                code_chunk,
                cursor,
                kind,
                false,
                true,
                &protected_idents,
                &protected_go_pkgs,
                &l3_map,
                &member_selector_spans,
                &l1_spans,
                &analysis.sql_keywords,
                plan,
                vault,
            ));
        }

        let seg_text = &after_l1[sp.start..sp.end];
        match sk {
            SegKind::Protected => {
                out.push_str(seg_text);
            }
            SegKind::Comment {
                is_block,
                has_non_ascii,
            } => {
                let should_redact = match comment_policy {
                    EffectiveCommentPolicy::Keep => false,
                    EffectiveCommentPolicy::RedactNonAscii => has_non_ascii,
                    EffectiveCommentPolicy::Strip => true,
                };
                if should_redact {
                    out.push_str(&redact_comment_preserve_lines(seg_text, kind, is_block));
                } else {
                    // Keep ASCII comment, still map business stems inside it
                    out.push_str(&forward_map_slice(
                        seg_text,
                        sp.start,
                        kind,
                        false,
                        false,
                        &protected_idents,
                        &protected_go_pkgs,
                        &l3_map,
                        &member_selector_spans,
                        &l1_spans,
                        &analysis.sql_keywords,
                        plan,
                        vault,
                    ));
                }
            }
            SegKind::String { is_raw } => {
                // Inside strings/struct tags/raw SQL: map business stems respecting escapes,
                // never applying L3 symbol obfuscation inside literals.
                out.push_str(&forward_map_slice(
                    seg_text,
                    sp.start,
                    kind,
                    !is_raw,
                    false,
                    &protected_idents,
                    &protected_go_pkgs,
                    &l3_map,
                    &member_selector_spans,
                    &l1_spans,
                    &analysis.sql_keywords,
                    plan,
                    vault,
                ));
            }
        }

        cursor = sp.end;
    }

    if cursor < after_l1.len() {
        out.push_str(&forward_map_slice(
            &after_l1[cursor..],
            cursor,
            kind,
            false,
            true,
            &protected_idents,
            &protected_go_pkgs,
            &l3_map,
            &member_selector_spans,
            &l1_spans,
            &analysis.sql_keywords,
            plan,
            vault,
        ));
    }

    Ok(out)
}

/// Reverse exact aliases and aliases reused inside new compound names, without
/// feeding a recovered original spelling back into either substitution pass.
pub(crate) fn reverse_identifier(token: &str, l3: bool, vault: &Vault, go: bool) -> String {
    if l3 && (token.contains("Cv") || token.contains("cv")) {
        let mut out = String::new();
        let mut end = 0;
        for m in crate::vault::l3_occurrences(token) {
            let alias = m.as_str();
            let variant;
            let real = match vault.reverse_l3(alias) {
                Some(real) => Some(real),
                None if alias != token => {
                    // AI often promotes a lower-case alias to a PascalCase
                    // segment in a new name: testCvFn123456 -> testQuoteRate.
                    let mut other = alias.to_owned();
                    if alias.starts_with('c') { other[..1].make_ascii_uppercase(); }
                    else { other[..1].make_ascii_lowercase(); }
                    variant = vault.reverse_l3(&other).map(|orig| {
                        let mut word = orig.to_owned();
                        if let Some(first) = word.get_mut(..1) {
                            if alias.starts_with('c') { first.make_ascii_lowercase(); }
                            else { first.make_ascii_uppercase(); }
                        }
                        word
                    });
                    variant.as_deref()
                }
                None => None,
            };
            if let Some(real) = real {
                out.push_str(&stemmer::reverse_map_identifier(&token[end..m.start()], vault, go));
                out.push_str(real);
                end = m.end();
            }
        }
        if end > 0 {
            out.push_str(&stemmer::reverse_map_identifier(&token[end..], vault, go));
            return out;
        }
    }
    stemmer::reverse_map_identifier(token, vault, go)
}

/// A qualified enum label belongs to its receiver. For an unqualified switch
/// label or static import use, only accept an unambiguous generated spelling
/// that did not already occur literally anywhere in the original inventory.
fn reverse_java_case<'a>(prefix: &str, token: &str, vault: &'a Vault) -> Option<&'a str> {
    let enums = vault.java_case_labels.get(token)?;
    if let Some(path) = prefix.trim_end().strip_suffix('.') {
        let en = path.trim_end()
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()?;
        if !en.is_empty() {
            return enums.get(en).map(String::as_str);
        }
    }
    let mut names = enums.values();
    let first = names.next()?;
    if names.all(|s| s == first) && !vault.reserved_repo_tokens.contains(&token.to_ascii_lowercase()) {
        Some(first)
    } else {
        None
    }
}

/// Reverse-map L3 symbols + L2 stems inside a non-L1 text slice, respecting string escape
/// sequences (`\"`, `\n`, `\t`, `\\`) when inside quoted strings.
fn reverse_map_non_l1_slice(
    slice: &str,
    kind: LanguageKind,
    level: AnonymizationLevel,
    vault: &Vault,
) -> String {
    if slice.is_empty() {
        return String::new();
    }

    let preserve_go_vis = kind == LanguageKind::Go;
    let bytes = slice.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);

    // Track whether we are inside a non-raw quoted string so `\n` / `\"` escape sequences
    // never glue onto the following identifier (e.g. `"\"velrik\""`, `"hello\nvelrik"`).
    let mut in_double_quote = false;
    let mut in_backtick = false;
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];

        // Handle backtick raw strings in Go / SQL
        if !in_double_quote && matches!(kind, LanguageKind::Go | LanguageKind::Sql) && b == b'`' {
            in_backtick = !in_backtick;
            out.push('`');
            i += 1;
            continue;
        }

        // Track double quotes
        if !in_backtick
            && !matches!(kind, LanguageKind::Markdown | LanguageKind::PlainText)
            && b == b'"'
        {
            in_double_quote = !in_double_quote;
            out.push('"');
            i += 1;
            continue;
        }

        // Preserve escape sequences inside double-quoted strings
        if in_double_quote && !in_backtick && b == b'\\' && i + 1 < n {
            let esc_end = advance_escape_end(slice, i);
            out.push_str(&slice[i..esc_end]);
            i = esc_end;
            continue;
        }

        if b == b'\n' {
            // Reset single-line double-quote state on newline (guard partial hunks!)
            in_double_quote = false;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &slice[start..i];

            if kind == LanguageKind::Java && level == AnonymizationLevel::L3 && !in_double_quote {
                if let Some(label) = reverse_java_case(&slice[..start], tok, vault) {
                    out.push_str(label);
                    continue;
                }
            }
            out.push_str(&reverse_identifier(tok, level == AnonymizationLevel::L3, vault, preserve_go_vis));
        } else {
            let ch = slice[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

/// Reverse-map a shadow UTF-8 file's content (or hunk slice) back to original domain stems,
/// L3 symbols, and L1 tokens (including newly AI-invented identifiers containing mapped stems).
///
/// Uses a single non-interfering pass over L1 placeholder spans vs non-L1 regions so restored
/// L1 values are never re-mangled by L2/L3 reverse mapping and vice versa.
pub fn reverse_map_content(
    shadow_content: &str,
    _rel_path: &Path,
    kind: LanguageKind,
    level: AnonymizationLevel,
    vault: &Vault,
    _config: &Config,
) -> String {
    if shadow_content.is_empty() || kind == LanguageKind::Binary {
        return shadow_content.to_string();
    }

    let l1_spans = l1::find_l1_placeholder_spans(shadow_content, vault);

    if level == AnonymizationLevel::L1 {
        return l1::unmask_l1(shadow_content, vault);
    }

    if kind == LanguageKind::Python {
        // Segment genuine Python escapes, not backslashes inside raw strings. In
        // '\nvelrik' the escape and the word have no ASCII identifier boundary.
        let mut special: BTreeMap<Span, String> = l1_spans.into_iter().collect();
        if let Some(t) = lang::python::tree(shadow_content) {
            lang::python::visit(t.root_node(), |n| {
                if matches!(n.kind(), "escape_sequence" | "string_start" | "string_end") {
                    let sp = lang::python::span(n);
                    if !special
                        .range(..Span::new(sp.end, 0))
                        .next_back()
                        .map_or(false, |(p, _)| sp.start < p.end)
                    {
                        special.insert(sp, shadow_content[sp.start..sp.end].into());
                    }
                }
            });
        }
        let mut out = String::with_capacity(shadow_content.len());
        let mut at = 0;
        let words = |s: &str, out: &mut String| {
            let mut pos = 0;
            for_each_ident_token(s, false, |a, b, word| {
                out.push_str(&s[pos..a]);
                out.push_str(&reverse_identifier(
                    word,
                    level == AnonymizationLevel::L3,
                    vault,
                    false,
                ));
                pos = b;
            });
            out.push_str(&s[pos..]);
        };
        for (sp, replacement) in special {
            if sp.start >= at {
                words(&shadow_content[at..sp.start], &mut out);
                out.push_str(&replacement);
                at = sp.end;
            }
        }
        words(&shadow_content[at..], &mut out);
        return out;
    }

    let mut out = String::with_capacity(shadow_content.len());
    let mut cursor = 0usize;

    for (sp, orig_l1) in l1_spans {
        if sp.start < cursor {
            continue;
        }
        if sp.start > cursor {
            out.push_str(&reverse_map_non_l1_slice(
                &shadow_content[cursor..sp.start],
                kind,
                level,
                vault,
            ));
        }
        out.push_str(&orig_l1);
        cursor = sp.end;
    }

    if cursor < shadow_content.len() {
        out.push_str(&reverse_map_non_l1_slice(
            &shadow_content[cursor..],
            kind,
            level,
            vault,
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_vocabulary_blocks_existing_repo_tokens_and_maps_stems() {
        let cfg = Config::default();
        let mut vault = Vault::new_deterministic("mapper-discover-seed");

        let files = vec![(
            PathBuf::from("src/main/java/com/acme/payroll/controller/PayrollController.java"),
            r#"package com.acme.payroll.controller;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
// 薪酬核算接口：对接 AcmeERP
@RestController
public class PayrollController {
    private String velrik = "existing_repo_identifier";
    @GetMapping("/subsidiaries/{subsidiaryId}/payrolls")
    public String listPayrolls(String subsidiaryId) {
        return "sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c";
    }
}
"#
            .to_string(),
        )];

        let count = discover_repo_vocabulary(&files, &cfg, &mut vault).unwrap();
        assert!(count >= 3);
        assert!(vault.stems.contains_original("acme"));
        assert!(vault.stems.contains_original("payroll"));
        assert!(vault.stems.contains_original("subsidiary"));

        // Existing repo token `velrik` MUST NEVER be chosen as a fake stem!
        assert!(!vault.stems.contains_fake("velrik"));
        assert!(vault.reserved_repo_tokens.contains("velrik"));

        // Protected Spring/Java tokens MUST NOT be mapped!
        assert!(!vault.stems.contains_original("springframework"));
        assert!(!vault.stems.contains_original("restcontroller"));
        assert!(!vault.stems.contains_original("controller"));

        // Observed plurals recorded!
        assert_eq!(
            vault.stem_entries["subsidiary"].original_plural.as_deref(),
            Some("subsidiaries")
        );
        assert_eq!(
            vault.stem_entries["payroll"].original_plural.as_deref(),
            Some("payrolls")
        );
    }

    #[test]
    fn java_sync_path_content_mybatis_pom_and_ai_reverse() {
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("acme".to_string(), "nalvor".to_string());
        cfg.stem_glossary
            .insert("payroll".to_string(), "velrik".to_string());
        cfg.stem_glossary
            .insert("subsidiary".to_string(), "torvek".to_string());

        let mut vault = Vault::new_deterministic("java-sync-seed");

        let java_src = "package com.acme.payroll.controller;\r\n\
import org.springframework.web.bind.annotation.RestController;\r\n\
import com.acme.payroll.model.PayrollRecord;\r\n\
// 薪酬核算接口：根据子公司查询\r\n\
@RestController\r\n\
public class PayrollController {\r\n\
    private static final String KEY = \"sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c\";\r\n\
    public PayrollController() {}\r\n\
    public String getSubsidiariesByPayroll() {\r\n\
        return \"\\\"payroll\\\"\";\r\n\
    }\r\n\
}\r\n";

        let pom_xml = r#"<project>
  <groupId>com.acme.payroll</groupId>
  <artifactId>acme-payroll-service</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
  </dependencies>
  <url>https://nexus.acme-corp.internal/repository/maven-releases/</url>
</project>"#;

        let files = vec![
            (
                PathBuf::from("src/main/java/com/acme/payroll/controller/PayrollController.java"),
                java_src.to_string(),
            ),
            (PathBuf::from("pom.xml"), pom_xml.to_string()),
        ];

        discover_repo_vocabulary(&files, &cfg, &mut vault).unwrap();

        let analysis = FileAnalysis {
            language: Some(LanguageKind::Java),
            package_name: Some("com.acme.payroll.controller".to_string()),
            public_type_name: Some("PayrollController".to_string()),
            ..FileAnalysis::default()
        };

        let shadow_path = map_file_path(
            "src/main/java/com/acme/payroll/controller/PayrollController.java",
            LanguageKind::Java,
            &analysis,
            AnonymizationLevel::L2,
            &mut vault,
            &cfg,
        )
        .unwrap();
        assert_eq!(
            shadow_path,
            "src/main/java/com/nalvor/velrik/controller/VelrikController.java"
        );

        let shadow_java = anonymize_content(
            java_src,
            Path::new("src/main/java/com/acme/payroll/controller/PayrollController.java"),
            LanguageKind::Java,
            AnonymizationLevel::L2,
            EffectiveCommentPolicy::RedactNonAscii,
            &mut vault,
            &cfg,
        )
        .unwrap();

        assert!(shadow_java.contains("package com.nalvor.velrik.controller;"));
        assert!(
            shadow_java.contains("import org.springframework.web.bind.annotation.RestController;")
        );
        assert!(shadow_java.contains("import com.nalvor.velrik.model.VelrikRecord;"));
        assert!(shadow_java.contains("// [comment]\r\n"));
        assert!(shadow_java.contains("public class VelrikController"));
        assert!(shadow_java.contains("public VelrikController()"));
        assert!(shadow_java.contains("getTorveksByVelrik"));
        assert!(shadow_java.contains("\"\\\"velrik\\\"\""));
        assert!(!shadow_java.contains("sk_live_acme_"));
        assert!(!shadow_java.contains("薪酬"));
        // Exact line count preserved!
        assert_eq!(shadow_java.lines().count(), java_src.lines().count());

        let shadow_pom = anonymize_content(
            pom_xml,
            Path::new("pom.xml"),
            LanguageKind::Xml,
            AnonymizationLevel::L2,
            EffectiveCommentPolicy::RedactNonAscii,
            &mut vault,
            &cfg,
        )
        .unwrap();
        assert!(shadow_pom.contains("<groupId>com.nalvor.velrik</groupId>"));
        assert!(shadow_pom.contains("<artifactId>nalvor-velrik-service</artifactId>"));
        assert!(shadow_pom.contains("<groupId>org.springframework.boot</groupId>"));
        assert!(!shadow_pom.contains("nexus.acme-corp.internal"));

        // Newly AI-created file path & content reverse mapping
        assert_eq!(
            reverse_map_file_path(
                "src/main/java/com/nalvor/velrik/util/VelrikAuditHelper.java",
                &vault,
                None
            ),
            "src/main/java/com/acme/payroll/util/PayrollAuditHelper.java"
        );

        let ai_new_java = r#"package com.nalvor.velrik.util;
public class VelrikAuditHelper {
    public static final int MAX_VELRIK_RETRY = 3;
    public boolean validateVelrikBatch(int torveksCount) {
        return torveksCount > 0;
    }
}
"#;
        let restored_new = reverse_map_content(
            ai_new_java,
            Path::new("src/main/java/com/acme/payroll/util/PayrollAuditHelper.java"),
            LanguageKind::Java,
            AnonymizationLevel::L2,
            &vault,
            &cfg,
        );
        assert!(restored_new.contains("package com.acme.payroll.util;"));
        assert!(restored_new.contains("public class PayrollAuditHelper"));
        assert!(restored_new.contains("MAX_PAYROLL_RETRY"));
        assert!(restored_new.contains("validatePayrollBatch"));
        assert!(restored_new.contains("subsidiariesCount"));
    }

    #[test]
    fn go_visibility_struct_tags_raw_sql_gomod_and_l3_roundtrip() {
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("payroll".to_string(), "velrik".to_string());
        cfg.stem_glossary
            .insert("subsidiary".to_string(), "torvek".to_string());
        cfg.stem_glossary
            .insert("finops".to_string(), "nalvor".to_string());

        let mut vault = Vault::new_deterministic("go-test-seed");

        let go_mod = "module git.acme-corp.internal/finops/payroll-gateway\n\ngo 1.22\n\nrequire gopkg.in/yaml.v3 v3.0.1\n";
        let go_src = r#"package payroll

import (
	"net/http"
	"git.acme-corp.internal/finops/payroll-gateway/internal/payroll"
)

// 校验发薪金额
type PayrollLedger struct {
	PayrollID string `json:"payroll_id" db:"payroll_id"`
}

func normalizePayrollKey(code string) string {
	const q = `SELECT payroll_id FROM t_payroll_record`
	localPayrollBuf := q + code
	return localPayrollBuf
}

func HandlePayrollQuery(w http.ResponseWriter, r *http.Request) {
	_ = normalizePayrollKey("x")
}
"#;

        let files = vec![
            (PathBuf::from("go.mod"), go_mod.to_string()),
            (
                PathBuf::from("internal/payroll/ledger.go"),
                go_src.to_string(),
            ),
        ];
        discover_repo_vocabulary(&files, &cfg, &mut vault).unwrap();

        let shadow_mod = anonymize_content(
            go_mod,
            Path::new("go.mod"),
            LanguageKind::GoMod,
            AnonymizationLevel::L2,
            EffectiveCommentPolicy::RedactNonAscii,
            &mut vault,
            &cfg,
        )
        .unwrap();
        assert!(shadow_mod.contains(".example.test/nalvor/velrik-gateway"));
        assert!(shadow_mod.contains("require gopkg.in/yaml.v3 v3.0.1"));

        let shadow_go_l3 = anonymize_content(
            go_src,
            Path::new("internal/payroll/ledger.go"),
            LanguageKind::Go,
            AnonymizationLevel::L3,
            EffectiveCommentPolicy::Strip,
            &mut vault,
            &cfg,
        )
        .unwrap();

        assert!(shadow_go_l3.contains("package velrik"));
        assert!(shadow_go_l3.contains("\"net/http\""));
        assert!(shadow_go_l3.contains(".example.test/nalvor/velrik-gateway/internal/velrik\""));
        assert!(shadow_go_l3.contains("`json:\"velrik_id\" db:\"velrik_id\"`"));
        assert!(shadow_go_l3.contains("`SELECT velrik_id FROM t_velrik_record`"));
        assert!(shadow_go_l3.contains("http.ResponseWriter"));
        assert!(shadow_go_l3.contains("func HandleVelrikQuery("));
        // Package-level unexported Go function stays consistently L2 stem-mapped for multi-file `go build`
        assert!(shadow_go_l3.contains("func normalizeVelrikKey("));
        // Function-local variable obfuscated in L3 MUST start with lowercase `cvSym`!
        assert!(shadow_go_l3.contains("cvSym"));
        assert!(!shadow_go_l3.contains("localPayrollBuf"));

        // Reverse L3 back to original!
        let restored = reverse_map_content(
            &shadow_go_l3,
            Path::new("internal/payroll/ledger.go"),
            LanguageKind::Go,
            AnonymizationLevel::L3,
            &vault,
            &cfg,
        );
        assert!(restored.contains("package payroll"));
        assert!(
            restored.contains("\"git.acme-corp.internal/finops/payroll-gateway/internal/payroll\"")
        );
        assert!(restored.contains("func normalizePayrollKey(code string) string"));
        assert!(restored.contains("localPayrollBuf := q + code"));
        assert!(restored.contains("return localPayrollBuf"));
        assert!(restored.contains("`json:\"payroll_id\" db:\"payroll_id\"`"));
        assert!(restored.contains("`SELECT payroll_id FROM t_payroll_record`"));
        assert!(
            restored.contains("func HandlePayrollQuery(w http.ResponseWriter, r *http.Request)")
        );

        // Cross-level export path mapping (L1 -> L2 -> L3) MUST NOT collide in `vault.paths`!
        let p_l1 = map_file_path(
            "internal/payroll/ledger.go",
            LanguageKind::Go,
            &FileAnalysis::default(),
            AnonymizationLevel::L1,
            &mut vault,
            &cfg,
        )
        .unwrap();
        let p_l2 = map_file_path(
            "internal/payroll/ledger.go",
            LanguageKind::Go,
            &FileAnalysis::default(),
            AnonymizationLevel::L2,
            &mut vault,
            &cfg,
        )
        .unwrap();
        let p_l3 = map_file_path(
            "internal/payroll/ledger.go",
            LanguageKind::Go,
            &FileAnalysis::default(),
            AnonymizationLevel::L3,
            &mut vault,
            &cfg,
        )
        .unwrap();
        assert_eq!(p_l1, "internal/payroll/ledger.go");
        assert_eq!(p_l2, p_l3);
        assert!(p_l2.starts_with("internal/velrik/"));
    }

    #[test]
    fn e7_l3_preserves_member_access_selectors_in_java_and_go() {
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("zorbix".to_string(), "velrik".to_string());
        let mut vault = Vault::new_deterministic("e7-seed");

        let java_b = r#"public class B {
    public int f(A a, int zorbix) {
        return a.zorbix + zorbix;
    }
}
"#;
        let files = vec![(PathBuf::from("B.java"), java_b.to_string())];
        discover_repo_vocabulary(&files, &cfg, &mut vault).unwrap();

        let shadow_b = anonymize_content(
            java_b,
            Path::new("B.java"),
            LanguageKind::Java,
            AnonymizationLevel::L3,
            EffectiveCommentPolicy::Strip,
            &mut vault,
            &cfg,
        )
        .unwrap();

        // Member access `a.zorbix` MUST keep its L2 stem `a.velrik` (NEVER `a.cvSym*`)!
        assert!(
            shadow_b.contains("a.velrik"),
            "L3 corrupted Java member access `a.zorbix`:\n{}",
            shadow_b
        );
        // Local parameter `zorbix` gets L3 symbol `cvSym*`
        assert!(
            shadow_b.contains("+ cvSym"),
            "expected local parameter L3 rename:\n{}",
            shadow_b
        );
        // Roundtrip restores exact original expression
        let restored = reverse_map_content(
            &shadow_b,
            Path::new("B.java"),
            LanguageKind::Java,
            AnonymizationLevel::L3,
            &vault,
            &cfg,
        );
        assert!(
            restored.contains("return a.zorbix + zorbix;"),
            "{}",
            restored
        );

        // Go composite literal keyed field `A{zorbix: zorbix}`
        let go_src = r#"package demo
type A struct { zorbix int }
func f(a A, zorbix int) int {
	x := A{zorbix: zorbix}
	return a.zorbix + x.zorbix + zorbix
}
"#;
        let shadow_go = anonymize_content(
            go_src,
            Path::new("demo.go"),
            LanguageKind::Go,
            AnonymizationLevel::L3,
            EffectiveCommentPolicy::Strip,
            &mut vault,
            &cfg,
        )
        .unwrap();
        assert!(shadow_go.contains("A{velrik: cvSym"), "{}", shadow_go);
        assert!(
            shadow_go.contains("a.velrik + x.velrik + cvSym"),
            "{}",
            shadow_go
        );
    }

    #[test]
    fn e8_l3_strip_preserves_go_build_constraints_and_directives() {
        let cfg = Config::default();
        let mut vault = Vault::new_deterministic("e8-seed");

        let go_a = "//go:build linux\n// +build linux\n\n// prose comment to strip\npackage p\n\n//go:noinline\nfunc f() {}\n";
        let go_b = "//go:build !linux\n\npackage p\n\nfunc f() {}\n";

        let shadow_a = anonymize_content(
            go_a,
            Path::new("impl_one.go"),
            LanguageKind::Go,
            AnonymizationLevel::L3,
            EffectiveCommentPolicy::Strip,
            &mut vault,
            &cfg,
        )
        .unwrap();
        let shadow_b = anonymize_content(
            go_b,
            Path::new("impl_two.go"),
            LanguageKind::Go,
            AnonymizationLevel::L3,
            EffectiveCommentPolicy::Strip,
            &mut vault,
            &cfg,
        )
        .unwrap();

        assert!(shadow_a.contains("//go:build linux\n"), "{}", shadow_a);
        assert!(shadow_a.contains("// +build linux\n"), "{}", shadow_a);
        assert!(shadow_a.contains("//go:noinline\n"), "{}", shadow_a);
        assert!(
            shadow_a.contains("// [comment]\n"),
            "prose comment should be stripped: {}",
            shadow_a
        );
        assert!(!shadow_a.contains("prose comment"), "{}", shadow_a);
        assert!(shadow_b.contains("//go:build !linux\n"), "{}", shadow_b);
    }

    #[test]
    fn e10_l1_reverse_path_ignores_previous_l2_vocabulary() {
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("payroll".to_string(), "velrik".to_string());
        let mut vault = Vault::new_deterministic("e10-seed");
        vault
            .register_pinned_stem("payroll", "velrik", None, &BTreeSet::new())
            .unwrap();
        vault
            .record_path_mapping("PayrollNote.txt", "VelrikNote.txt")
            .unwrap();

        let l1_state = ShadowExportState::new(
            Path::new("shadow_l1"),
            AnonymizationLevel::L1,
            EffectiveCommentPolicy::Keep,
            "abc123".to_string(),
            None,
            1700000000,
        );

        // New file `VelrikNote.txt` added to an L1 shadow MUST stay `VelrikNote.txt`!
        assert_eq!(
            reverse_map_file_path("VelrikNote.txt", &vault, Some(&l1_state)),
            "VelrikNote.txt"
        );
        // Whereas in an L2 shadow, `VelrikNote.txt` maps back to `PayrollNote.txt`.
        let l2_state = ShadowExportState::new(
            Path::new("shadow_l2"),
            AnonymizationLevel::L2,
            EffectiveCommentPolicy::RedactNonAscii,
            "abc123".to_string(),
            None,
            1700000000,
        );
        assert_eq!(
            reverse_map_file_path("VelrikNote.txt", &vault, Some(&l2_state)),
            "PayrollNote.txt"
        );
    }
}
