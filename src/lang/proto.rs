//! Protobuf contract inventory. This lexer never resolves an import on disk. Its byte spans
//! are shared by mapping, vocabulary review, generated-code planning, audit and slicing.
use super::LanguageAnalyzer;
use crate::config::Config;
use crate::types::{
    CommentSpan, ExtractedToken, FileAnalysis, ImportInfo, LanguageKind, Span, StringSpan,
    SymbolKind, Visibility,
};
use std::path::Path;

pub struct ProtoAnalyzer;

/// Generator affixes and the conventional zero enum label; not global
/// dictionary additions for projects that do not use Protobuf.
pub(crate) const GENERATOR_WORDS: &[&str] = &["servicer", "unimplemented", "unspecified"];

#[derive(Default)]
pub(crate) struct Schema {
    pub analysis: FileAnalysis,
    pub java_multiple: bool,
    pub java_package: Option<String>,
    pub java_outer: Option<String>,
    pub go_package: Option<String>,
    pub declarations: Vec<Declaration>,
    valid: bool,
}

pub(crate) struct Declaration {
    pub owner: String,
    pub kind: SymbolKind,
    pub name: String,
    pub field: Option<(FieldShape, String)>,
    /// A oneof member remains a field of its message, but also declares a Java case label.
    pub oneof: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldShape {
    Singular,
    Repeated,
    Map,
    Oneof,
}

// Read the (possibly qualified) value type immediately before a field name.
// For map<K,V>, only V can be returned by a Java map accessor.
fn field_shape(w: &[Lexeme], i: usize) -> (FieldShape, String) {
    let prev = w[i - 1].text;
    if prev == "oneof" {
        return (FieldShape::Oneof, String::new());
    }
    let end = if prev == ">" { i - 2 } else { i - 1 };
    let mut start = end;
    while start > 0 && w[start - 1].text == "." {
        start -= 1;
        if start == 0 || !ident(w[start - 1].text) || grammar(w[start - 1].text) {
            break;
        }
        start -= 1;
    }
    let shape = if prev == ">" {
        FieldShape::Map
    } else if start > 0 && w[start - 1].text == "repeated" {
        FieldShape::Repeated
    } else {
        FieldShape::Singular
    };
    (shape, w[start..=end].iter().map(|t| t.text).collect())
}
#[derive(Clone, Copy)]
struct Lexeme<'a> {
    text: &'a str,
    span: Span,
}
impl Lexeme<'_> {
    fn quoted(self) -> bool {
        self.text.starts_with(&['"', '\''][..])
    }
}

fn lex<'a>(src: &'a str, a: &mut FileAnalysis) -> (Vec<Lexeme<'a>>, bool) {
    let b = src.as_bytes();
    let (mut i, mut valid) = (0, true);
    let mut words = Vec::new();
    while i < b.len() {
        let start = i;
        let c = b[i];
        i += 1;
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'/' && (b.get(i) == Some(&b'/') || b.get(i) == Some(&b'*')) {
            let block = b[i] == b'*';
            i += 1;
            if block {
                if let Some(end) = src[i..].find("*/") {
                    i += end + 2;
                } else {
                    i = b.len();
                    valid = false;
                }
            } else {
                i += src[i..].find(&['\n', '\r'][..]).unwrap_or(b.len() - i);
            }
            let text = &src[start..i];
            a.comments.push(CommentSpan {
                span: Span::new(start, i),
                is_block: block,
                is_doc: text.starts_with("/**"),
                has_non_ascii: !text.is_ascii(),
            });
            continue;
        }
        if matches!(c, b'"' | b'\'') {
            let mut closed = false;
            while i < b.len() {
                let ch = b[i];
                i += 1;
                if ch == c {
                    closed = true;
                    break;
                }
                if ch == b'\\' && i < b.len() {
                    i += 1;
                }
            }
            valid &= closed;
            a.strings.push(StringSpan {
                span: Span::new(start, i),
                is_raw: false,
                is_struct_tag: false,
                has_non_ascii: !src[start..i].is_ascii(),
            });
        } else if c.is_ascii_alphanumeric() || c == b'_' {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
        } else if !c.is_ascii() {
            i = start + src[start..].chars().next().unwrap().len_utf8();
        }
        words.push(Lexeme {
            text: &src[start..i],
            span: Span::new(start, i),
        });
    }
    (words, valid)
}
fn ident(s: &str) -> bool {
    s.as_bytes()
        .first()
        .map_or(false, |c| c.is_ascii_alphabetic() || *c == b'_')
}
fn unquote(s: &str) -> Option<&str> {
    let c = s.chars().next()?;
    if c != '"' && c != '\'' {
        return None;
    }
    s.strip_prefix(c)?.strip_suffix(c)
}
pub(crate) fn external(path: &str) -> bool {
    path == "validate/validate.proto"
        || (path.ends_with(".proto")
            && (path.starts_with("google/protobuf/") || path.starts_with("google/api/"))
            && path
                .split('/')
                .all(|p| !matches!(p, "" | "." | "..") && !p.contains('\\')))
}

fn grammar(s: &str) -> bool {
    matches!(
        s,
        "syntax"
            | "edition"
            | "package"
            | "import"
            | "weak"
            | "public"
            | "option"
            | "message"
            | "enum"
            | "service"
            | "rpc"
            | "returns"
            | "stream"
            | "oneof"
            | "map"
            | "optional"
            | "required"
            | "repeated"
            | "group"
            | "extend"
            | "extensions"
            | "reserved"
            | "to"
            | "max"
            | "double"
            | "float"
            | "int32"
            | "int64"
            | "uint32"
            | "uint64"
            | "sint32"
            | "sint64"
            | "fixed32"
            | "fixed64"
            | "sfixed32"
            | "sfixed64"
            | "bool"
            | "string"
            | "bytes"
            | "true"
            | "false"
            | "inf"
            | "nan"
            | "default"
            | "packed"
            | "deprecated"
            | "json_name"
            | "lazy"
            | "ctype"
            | "jstype"
            | "allow_alias"
    )
}
fn token(a: &mut FileAnalysis, text: &str, span: Span, kind: SymbolKind, protected: bool) {
    a.tokens.push(ExtractedToken {
        span,
        text: text.into(),
        kind,
        visibility: Visibility::Public,
        protected,
    });
}
pub(crate) fn parse(src: &str) -> Schema {
    let mut s = Schema::default();
    s.analysis.language = Some(LanguageKind::Proto);
    let (w, valid) = lex(src, &mut s.analysis);
    s.valid = valid;
    let at = |i: usize| w.get(i).map_or("", |t| t.text);
    let mut stack: Vec<(String, SymbolKind)> = Vec::new();
    let mut pending = None;
    let mut i = 0;
    while i < w.len() {
        let t = w[i];
        let (p, n) = (if i == 0 { "" } else { at(i - 1) }, at(i + 1));
        if t.text == "{" {
            stack.push(
                pending
                    .take()
                    .unwrap_or_else(|| (String::new(), SymbolKind::IdentifierRef)),
            );
        } else if t.text == "}" {
            s.valid &= stack.pop().is_some();
            pending = None;
        } else if t.text == ";" {
            pending = None;
        }
        if t.quoted() {
            if let Some(value) = unquote(t.text) {
                let body = Span::new(t.span.start + 1, t.span.end - 1);
                if p == "import"
                    || ((p == "public" || p == "weak") && i >= 2 && at(i - 2) == "import")
                {
                    let protected = external(value);
                    s.analysis.imports.push(ImportInfo {
                        raw_path: value.into(),
                        span: body,
                        is_external_protected: protected,
                        alias: None,
                    });
                    if protected {
                        token(&mut s.analysis, value, body, SymbolKind::Import, true);
                    } else if value.ends_with(".proto") {
                        token(
                            &mut s.analysis,
                            "proto",
                            Span::new(body.end - 5, body.end),
                            SymbolKind::IdentifierRef,
                            true,
                        );
                    }
                } else if p == "=" && i >= 2 {
                    match at(i - 2) {
                        "syntax" | "edition" => {
                            token(&mut s.analysis, value, body, SymbolKind::ConfigValue, true)
                        }
                        "java_package" if i >= 3 && at(i - 3) == "option" => {
                            s.java_package = Some(value.into());
                            s.analysis
                                .structural_spans
                                .push(("Protobuf Java package".into(), body));
                        }
                        "go_package" if i >= 3 && at(i - 3) == "option" => {
                            s.go_package = Some(value.into())
                        }
                        "java_outer_classname" if i >= 3 && at(i - 3) == "option" => {
                            s.java_outer = Some(value.into())
                        }
                        _ => (),
                    }
                }
            }
        } else if ident(t.text) {
            if t.text == "true"
                && p == "="
                && i >= 3
                && at(i - 2) == "java_multiple_files"
                && at(i - 3) == "option"
            {
                s.java_multiple = true;
            }
            // A qualified public API reference (not a global exemption for 'Timestamp', etc.).
            if (t.text == "google" && n == "." && matches!(at(i + 2), "protobuf" | "api"))
                || (t.text == "validate" && n == ".")
            {
                let mut end = i;
                while at(end + 1) == "." && ident(at(end + 2)) {
                    end += 2;
                }
                for j in (i..=end).step_by(2) {
                    token(
                        &mut s.analysis,
                        w[j].text,
                        w[j].span,
                        SymbolKind::IdentifierRef,
                        true,
                    );
                }
                i = end + 1;
                continue;
            }
            if p == "package" {
                let mut end = i;
                let mut pkg = t.text.to_owned();
                while at(end + 1) == "." && ident(at(end + 2)) {
                    end += 2;
                    pkg.push('.');
                    pkg.push_str(at(end));
                }
                s.analysis.package_name = Some(pkg.clone());
                token(
                    &mut s.analysis,
                    &pkg,
                    Span::new(t.span.start, w[end].span.end),
                    SymbolKind::Package,
                    false,
                );
                i = end + 1;
                continue;
            }
            let kind = match p {
                "service" => SymbolKind::InterfaceDecl,
                "rpc" => SymbolKind::MethodDecl,
                "message" | "group" => SymbolKind::StructDecl,
                "enum" => SymbolKind::EnumDecl,
                "oneof" => SymbolKind::FieldDecl,
                _ if n == "=" && p != "option" && !matches!(t.text, "syntax" | "edition") => {
                    match stack.last().map(|x| x.1) {
                        Some(SymbolKind::EnumDecl) if p != "[" => SymbolKind::ConstantDecl,
                        Some(SymbolKind::StructDecl | SymbolKind::FieldDecl)
                            if ident(p) || p == ">" =>
                        {
                            SymbolKind::FieldDecl
                        }
                        _ => SymbolKind::IdentifierRef,
                    }
                }
                _ => SymbolKind::IdentifierRef,
            };
            let decl = kind != SymbolKind::IdentifierRef;
            if decl {
                let owner = stack
                    .iter()
                    .filter_map(|(name, k)| {
                        if name.is_empty() || *k == SymbolKind::FieldDecl {
                            None
                        } else {
                            Some(name.as_str())
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(".");
                s.declarations.push(Declaration {
                    owner,
                    kind,
                    name: t.text.into(),
                    field: (kind == SymbolKind::FieldDecl).then(|| field_shape(&w, i)),
                    oneof: stack
                        .last()
                        .filter(|(_, k)| {
                            *k == SymbolKind::FieldDecl && kind == SymbolKind::FieldDecl
                        })
                        .map(|(name, _)| name.clone()),
                });
                if matches!(p, "service" | "message" | "enum" | "group" | "oneof") {
                    pending = Some((t.text.into(), kind));
                }
            }
            token(
                &mut s.analysis,
                t.text,
                t.span,
                kind,
                !decl && (grammar(t.text) || p == "option"),
            );
        }
        i += 1;
    }
    s.valid &= stack.is_empty();
    s
}
impl LanguageAnalyzer for ProtoAnalyzer {
    fn kind(&self) -> LanguageKind {
        LanguageKind::Proto
    }
    fn is_protected_import(&self, path: &str, _: &Config) -> bool {
        external(path)
    }
    fn analyze(&self, src: &str, _: &Path, _: &Config) -> FileAnalysis {
        parse(src).analysis
    }
}

/// A schema is already a contract. Keep every token, tag and option, not its commentary.
/// Preserve newlines and insert a separator so 'string/*...*/name' cannot fuse.
pub(crate) fn skeleton(src: &str, path: &Path) -> crate::Result<String> {
    let s = parse(src);
    if !s.valid {
        return Err(crate::CosveilError::Parse {
            path: path.into(),
            message: "unterminated protobuf contract".into(),
        });
    }
    let mut out = String::new();
    let mut pos = 0;
    for c in s.analysis.comments {
        out.push_str(&src[pos..c.span.start]);
        out.push(' ');
        out.extend(
            src[c.span.start..c.span.end]
                .chars()
                .filter(|c| matches!(c, '\r' | '\n')),
        );
        pos = c.span.end;
    }
    out.push_str(&src[pos..]);
    Ok(out)
}
