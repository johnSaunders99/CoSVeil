//! Synchronized text, configuration, and data file analyzer:
//! `.sql`, `.yml`/`.yaml`, `.xml` (MyBatis mappers + Maven `pom.xml` + generic XML),
//! `.properties`, `.json`, `.toml`, `.md`, `.env`, `go.mod`, and plain text.

use crate::config::Config;
use crate::lang::go::is_protected_go_import;
use crate::lang::java::is_protected_java_import;
use crate::lang::{
    collect_candidate_stems, looks_like_secret_or_infra_literal, wordlists, LanguageAnalyzer,
};
use crate::types::{
    CommentSpan, ExtractedToken, FileAnalysis, ImportInfo, LanguageKind, Span, StringSpan,
    SymbolKind, Visibility,
};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

/// Analyzer for structured configuration, SQL, XML, `go.mod`, and text files.
#[derive(Debug, Clone, Copy)]
pub struct ConfigTextAnalyzer {
    pub kind: LanguageKind,
}

impl ConfigTextAnalyzer {
    pub fn new(kind: LanguageKind) -> Self {
        ConfigTextAnalyzer { kind }
    }
}

impl LanguageAnalyzer for ConfigTextAnalyzer {
    fn kind(&self) -> LanguageKind {
        self.kind
    }

    fn analyze(&self, source: &str, _rel_path: &Path, config: &Config) -> FileAnalysis {
        let mut analysis = FileAnalysis {
            language: Some(self.kind),
            ..FileAnalysis::default()
        };
        let mut protected_idents_lower: HashSet<String> = HashSet::new();

        match self.kind {
            LanguageKind::Sql => analyze_sql(source, 0, config, &protected_idents_lower, &mut analysis),
            LanguageKind::Yaml => analyze_yaml(source, config, &protected_idents_lower, &mut analysis),
            LanguageKind::Xml => analyze_xml(source, config, &mut protected_idents_lower, &mut analysis),
            LanguageKind::Properties => {
                analyze_properties(source, config, &protected_idents_lower, &mut analysis)
            }
            LanguageKind::Env => {
                analyze_env(source, config, &protected_idents_lower, &mut analysis)
            }
            LanguageKind::Json => analyze_json(source, config, &protected_idents_lower, &mut analysis),
            LanguageKind::Toml => analyze_toml(source, config, &protected_idents_lower, &mut analysis),
            LanguageKind::GoMod => analyze_go_mod(source, config, &mut protected_idents_lower, &mut analysis),
            LanguageKind::Markdown | LanguageKind::PlainText => {
                analyze_plain_text(source, config, &protected_idents_lower, &mut analysis)
            }
            LanguageKind::Java | LanguageKind::Go | LanguageKind::Python | LanguageKind::Proto | LanguageKind::Binary => {
            }
        }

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
    }

    fn is_protected_import(&self, import_path: &str, config: &Config) -> bool {
        match self.kind {
            LanguageKind::GoMod => is_protected_go_import(import_path, config),
            LanguageKind::Xml => is_protected_java_import(import_path, config),
            _ => false,
        }
    }
}

/// Iterate lines yielding `(byte_start, line_without_crlf)` with exact UTF-8 byte offsets.
fn line_slices_with_offsets(source: &str) -> Vec<(usize, &str)> {
    let mut lines = Vec::new();
    let bytes = source.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let mut end = i;
            if end > start && bytes[end - 1] == b'\r' {
                end -= 1;
            }
            lines.push((start, &source[start..end]));
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        let mut end = bytes.len();
        if end > start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        lines.push((start, &source[start..end]));
    }
    lines
}

/// Advance past a backslash `\` and the full UTF-8 character immediately following it,
/// guaranteeing the returned byte index always lies on a valid UTF-8 char boundary.
fn advance_escaped_char(s: &str, backslash_idx: usize) -> usize {
    let next = backslash_idx + 1;
    if next >= s.len() {
        return s.len();
    }
    let ch_len = s[next..].chars().next().map_or(1, |c| c.len_utf8());
    next + ch_len
}

fn is_secret_config_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k.contains("password")
        || k.contains("passwd")
        || k.ends_with("pass")
        || k.contains("secret")
        || k.contains("token")
        || k.contains("api_key")
        || k.contains("api-key")
        || k.contains("apikey")
        || k.contains("private_key")
        || k.contains("private-key")
        || k.contains("dsn")
}

fn is_numeric_or_bool_literal(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return true;
    }
    matches!(
        t.to_ascii_lowercase().as_str(),
        "true" | "false" | "null" | "nil" | "none" | "yes" | "no" | "on" | "off"
    ) || t
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'+' || b == b'_')
}

// ============================================================================
// SQL Analyzer
// ============================================================================

// SQL grammar inventory, including all SQLite keywords plus common dialect extensions.
// Spelling alone does not determine whether an occurrence is grammar.
fn sql_keyword(word: &str) -> bool {
    static WORDS: once_cell::sync::Lazy<HashSet<&'static str>> = once_cell::sync::Lazy::new(|| {
        "add all alter analyze and any array as asc authorization begin between bigint binary bit boolean both by
         call cascade case cast char character check collate column comment commit constraint count create cross
         current current_date current_time current_timestamp current_user cursor database date datetime decimal
         declare default delete desc distinct do double drop else end escape except exclude execute exists explain
         false fetch filter first float following for foreign from full function generated grant group groups having
         identity if ignore ilike in include index inner inout insert int integer intersect interval into is isolation
         join json lateral leading left like limit local lock match materialized merge natural next no not null nulls
         numeric of offset on only option or order out outer over overlaps partition percent preceding precision primary
         procedure range read real recursive references rename replace restrict returning revoke right rollback rollup
         row rows schema select sequence set smallint some table temporary text then ties time timestamp to top trailing
         transaction trigger true truncate unbounded union unique unknown unsigned update use user using values varchar
         varying view when where window with within without work write year zone conflict duplicate key autoincrement
         auto_increment coalesce sum avg min max engine delimiter modify rank row_number serial stored virtual
         straight_join force abort action after always attach before concurrently deferrable deferred detach
         each exclusive fail glob immediate indexed initially instead isnull last nothing notnull others partial
         plan pragma query raise regexp reindex release savepoint simple temp vacuum".split_whitespace().collect()
    });
    WORDS.contains(word)
}

#[derive(Copy, Clone, Default, PartialEq)]
enum ForeignKeyPrefix {
    #[default]
    Other,
    On,
    OnEvent,
    OnEventNo,
}

/// SQL permits contextual words as object/column names. Keep unresolved contextual
/// words stable in *both* quote styles; only strict syntax loses protection when
/// quoted. Resolve the ambiguous grammar forms we can recognize from tokens.
#[derive(Default)]
struct SqlRoles {
    can_qualify: bool,
    after_dot: bool,
    foreign_key: ForeignKeyPrefix,
    rank_name: Option<Span>,
    calls: Vec<Option<Span>>,
    closed_call: Option<Span>,
}

impl SqlRoles {
    fn word(&mut self, name: &str, span: Span, quoted: bool, preserved: &mut BTreeSet<Span>) -> bool {
        // In a qualified name the component after the dot is an identifier,
        // even in dialects that allow an unquoted reserved word there.
        let syntax = !quoted && !self.after_dot;
        self.after_dot = false;
        self.can_qualify = true;
        // RANK(...) OVER / WITHIN GROUP is a function. FROM rank, "rank".id
        // and CREATE TABLE rank(...) are names and take the same stem mapping.
        if let Some(call) = self.closed_call.take() {
            if syntax && matches!(name, "over" | "within" | "filter") {
                preserved.insert(call);
            }
        }
        let ranking = matches!(
            name,
            "rank" | "dense_rank" | "percent_rank" | "cume_dist" | "row_number"
        );
        self.rank_name = if ranking { Some(span) } else { None };
        let strict = matches!(
            name,
            "select"
                | "from"
                | "where"
                | "group"
                | "order"
                | "having"
                | "union"
                | "distinct"
                | "and"
                | "or"
                | "not"
                | "null"
                | "then"
                | "else"
                | "into"
                | "create"
                | "table"
                | "join"
        );
        let grammar = if name == "action" {
            syntax && self.foreign_key == ForeignKeyPrefix::OnEventNo
        } else {
            !ranking && sql_keyword(name) && (syntax || !strict)
        };
        self.foreign_key = match (syntax, self.foreign_key, name) {
            (true, _, "on") => ForeignKeyPrefix::On,
            (true, ForeignKeyPrefix::On, "delete" | "update") => ForeignKeyPrefix::OnEvent,
            (true, ForeignKeyPrefix::OnEvent, "no") => ForeignKeyPrefix::OnEventNo,
            _ => ForeignKeyPrefix::Other,
        };
        if grammar {
            preserved.insert(span);
        }
        grammar
    }

    // Called for significant punctuation, literals and bindings, never trivia.
    fn punctuation(&mut self, byte: u8) {
        // A decimal point in e.g. SELECT 1. FROM t is not a name qualifier.
        self.after_dot = byte == b'.' && self.can_qualify;
        self.can_qualify = byte == b')';
        let name = self.rank_name.take();
        self.foreign_key = ForeignKeyPrefix::Other;
        self.closed_call = match byte {
            b'(' => {
                self.calls.push(name);
                None
            }
            b')' => self.calls.pop().flatten(),
            _ => None,
        };
    }
}

pub(crate) fn embedded_sql_keywords(source: &str, analysis: &mut FileAnalysis, config: &Config) {
    static START: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
        regex::Regex::new(
        r"(?i)^\s*(?:select|insert\s+into|update|delete\s+from|create|alter|drop|pragma|explain|with|where|join|order\s+by|group\s+by|from|union|limit|offset)\s+\S"
    ).unwrap()
    });
    for s in &analysis.strings {
        let literal = &source[s.span.start..s.span.end];
        let py = analysis.language == Some(LanguageKind::Python);
        let prefix = if py {
            literal.find(&['\'', '"'][..]).unwrap_or(0)
        } else {
            0
        };
        let width = if literal[prefix..].starts_with("\"\"\"")
            || (py && literal[prefix..].starts_with("'''"))
        {
            3
        } else {
            1
        };
        if literal.len() <= prefix + width * 2
            || !literal.is_char_boundary(width)
            || !literal.is_char_boundary(literal.len() - width)
        {
            continue;
        }
        let body = &literal[prefix + width..literal.len() - width];
        if START.is_match(body) {
            let mut sql = FileAnalysis::default();
            analyze_sql(
                body,
                s.span.start + prefix + width,
                config,
                &HashSet::new(),
                &mut sql,
            );
            if py {
                super::python::schema::embedded(
                    body,
                    s.span.start + prefix + width,
                    &sql,
                    &mut analysis.structural_spans,
                );
            }
            analysis.sql_keywords.extend(sql.sql_keywords);
        }
    }
}

fn analyze_sql(
    source: &str,
    base_offset: usize,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mybatis = analysis.language == Some(LanguageKind::Xml);
    let mut roles = SqlRoles::default();

    while i < len {
        // In .sql even a line starting with #{ is a MySQL comment. Only mapper XML has bindings.
        let hash_binding = mybatis && bytes[i..].starts_with(b"#{");
        if hash_binding || (mybatis && bytes[i..].starts_with(b"${")) {
            if let Some(end) = source[i+2..].find('}') {
                analysis.java_binding_values.push(Span::new(base_offset+i+2, base_offset+i+2+end));
            }
        }
        if bytes[i..].starts_with(b"--") || (bytes[i] == b'#' && !hash_binding) {
            let start = i;
            i += if bytes[i] == b'#' { 1 } else { 2 };
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            let text = &source[start..i];
            let span = Span::new(base_offset + start, base_offset + i);
            analysis.comments.push(CommentSpan {
                span,
                is_block: false,
                is_doc: false,
                has_non_ascii: !text.is_ascii(),
            });
            analysis.tokens.push(ExtractedToken {
                span,
                text: text.to_string(),
                kind: SymbolKind::Comment,
                visibility: Visibility::Unknown,
                protected: false,
            });
            continue;
        }

        // Block comment: `/* ... */`
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < len {
                i += 2;
            } else {
                i = len;
            }
            let text = &source[start..i];
            let span = Span::new(base_offset + start, base_offset + i);
            analysis.comments.push(CommentSpan {
                span,
                is_block: true,
                is_doc: false,
                has_non_ascii: !text.is_ascii(),
            });
            analysis.tokens.push(ExtractedToken {
                span,
                text: text.to_string(),
                kind: SymbolKind::Comment,
                visibility: Visibility::Unknown,
                protected: false,
            });
            continue;
        }

        // Single-quoted SQL string literal `'...'` (with `''` escape)
        if bytes[i] == b'\'' {
            roles.punctuation(bytes[i]);
            let start = i;
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                } else if bytes[i] == b'\\' && i + 1 < len {
                    i = advance_escaped_char(source, i);
                } else {
                    i += 1;
                }
            }
            let text = &source[start..i];
            let span = Span::new(base_offset + start, base_offset + i);
            analysis.strings.push(StringSpan {
                span,
                is_raw: false,
                is_struct_tag: false,
                has_non_ascii: !text.is_ascii(),
            });
            analysis.tokens.push(ExtractedToken {
                span,
                text: text.to_string(),
                kind: SymbolKind::StringLiteral,
                visibility: Visibility::Unknown,
                protected: false,
            });
            let inner = if closed && text.len() >= 2 {
                &text[1..text.len() - 1]
            } else if text.len() >= 1 {
                &text[1..]
            } else {
                ""
            };
            if !looks_like_secret_or_infra_literal(inner) {
                collect_candidate_stems(
                    inner,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }
            continue;
        }

        // Quoted SQL identifier `"..."` or `` `...` ``
        // SQLite/SQL Server also allow [name]. Only consume a single identifier
        // in brackets; a subscript expression must still be scanned as SQL.
        let bracket_name = bytes[i] == b'[' && {
            let mut end = i + 1;
            while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            end > i + 1 && bytes.get(end) == Some(&b']')
        };
        if bytes[i] == b'"' || bytes[i] == b'`' || bracket_name {
            let quote = if bracket_name { b']' } else { bytes[i] };
            let inner_start = i + 1;
            i += 1;
            while i < len && bytes[i] != quote {
                i += 1;
            }
            let inner_end = i;
            if i < len {
                i += 1;
            }
            if inner_end > inner_start {
                let ident = &source[inner_start..inner_end];
                let span = Span::new(base_offset + inner_start, base_offset + inner_end);
                let lower = ident.to_ascii_lowercase();
                let protected = roles.word(&lower, span, true, &mut analysis.sql_keywords)
                    || wordlists::is_protected_word(&lower, &config.protected_words);
                analysis.tokens.push(ExtractedToken {
                    span,
                    text: ident.to_string(),
                    kind: SymbolKind::SqlIdentifier,
                    visibility: Visibility::Public,
                    protected,
                });
                if !protected {
                    collect_candidate_stems(
                        ident,
                        config,
                        protected_idents_lower,
                        &mut analysis.candidate_stems,
                    );
                }
            } else {
                roles.punctuation(quote);
            }
            continue;
        }

        // MyBatis parameter placeholder `#{subsidiaryCode, jdbcType=VARCHAR}` or `${tableName}`
        if hash_binding || bytes[i..].starts_with(b"${") {
            roles.punctuation(bytes[i]);
            let param_start = i + 2;
            i += 2;
            while i < len && bytes[i] != b'}' {
                i += 1;
            }
            let param_end = i;
            if i < len {
                i += 1;
            }
            // First comma-separated piece is the parameter identifier (e.g. `subsidiaryCode`).
            let body = &source[param_start..param_end];
            let first = body.split(',').next().unwrap_or("");
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                let lead = first.len() - first.trim_start().len();
                let pstart = param_start + lead;
                let pend = pstart + trimmed.len();
                let protected = wordlists::is_protected_word(
                    &trimmed.to_ascii_lowercase(),
                    &config.protected_words,
                );
                analysis.tokens.push(ExtractedToken {
                    span: Span::new(base_offset + pstart, base_offset + pend),
                    text: trimmed.to_string(),
                    kind: SymbolKind::SqlIdentifier,
                    visibility: Visibility::Public,
                    protected,
                });
                if !protected {
                    collect_candidate_stems(
                        trimmed,
                        config,
                        protected_idents_lower,
                        &mut analysis.candidate_stems,
                    );
                }
            }
            continue;
        }

        // Bare SQL identifier
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            let ident = &source[start..i];
            let lower = ident.to_ascii_lowercase();
            let span = Span::new(base_offset + start, base_offset + i);
            let keyword = roles.word(&lower, span, false, &mut analysis.sql_keywords);
            let protected =
                keyword || wordlists::is_protected_word(&lower, &config.protected_words);
            analysis.tokens.push(ExtractedToken {
                span,
                text: ident.to_string(),
                kind: SymbolKind::SqlIdentifier,
                visibility: Visibility::Public,
                protected,
            });
            if !protected {
                collect_candidate_stems(
                    ident,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }
            continue;
        }

        if !bytes[i].is_ascii_whitespace() {
            roles.punctuation(bytes[i]);
        }
        i += 1;
    }
}

// ============================================================================
// YAML Analyzer
// ============================================================================

fn analyze_yaml(
    source: &str,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    for (line_start, line) in line_slices_with_offsets(source) {
        if line.trim().is_empty() {
            continue;
        }

        // Find YAML comment `# ...` (only outside quotes and at col 0 or preceded by whitespace).
        let comment_pos = find_yaml_comment_start(line);
        let code_part = match comment_pos {
            Some(pos) => {
                let ctext = &line[pos..];
                let cspan = Span::new(line_start + pos, line_start + line.len());
                analysis.comments.push(CommentSpan {
                    span: cspan,
                    is_block: false,
                    is_doc: false,
                    has_non_ascii: !ctext.is_ascii(),
                });
                analysis.tokens.push(ExtractedToken {
                    span: cspan,
                    text: ctext.to_string(),
                    kind: SymbolKind::Comment,
                    visibility: Visibility::Unknown,
                    protected: false,
                });
                &line[..pos]
            }
            None => line,
        };

        let trimmed_end = code_part.trim_end();
        if trimmed_end.trim().is_empty() {
            continue;
        }

        // Skip leading whitespace and optional YAML list dash `- `.
        let mut cursor = trimmed_end.len() - trimmed_end.trim_start().len();
        if trimmed_end[cursor..].starts_with("- ") {
            cursor += 2;
            while cursor < trimmed_end.len()
                && (trimmed_end.as_bytes()[cursor] == b' ' || trimmed_end.as_bytes()[cursor] == b'\t')
            {
                cursor += 1;
            }
        } else if trimmed_end[cursor..] == *"-" {
            continue;
        }

        let rest = &trimmed_end[cursor..];
        if let Some(colon_rel) = find_yaml_key_colon(rest) {
            let key_raw = rest[..colon_rel].trim_end();
            let key_span = Span::new(line_start + cursor, line_start + cursor + key_raw.len());
            let key_unquoted = key_raw.trim_matches('"').trim_matches('\'');
            let key_protected = wordlists::is_protected_word(
                &key_unquoted.to_ascii_lowercase(),
                &config.protected_words,
            );
            if !key_raw.is_empty() {
                analysis.tokens.push(ExtractedToken {
                    span: key_span,
                    text: key_raw.to_string(),
                    kind: SymbolKind::ConfigKey,
                    visibility: Visibility::Public,
                    protected: key_protected,
                });
                collect_candidate_stems(
                    key_unquoted,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }

            let val_part = &rest[colon_rel + 1..];
            let val_lead = val_part.len() - val_part.trim_start().len();
            let val_trimmed = val_part.trim();
            if !val_trimmed.is_empty() && !matches!(val_trimmed, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
                let val_start = line_start + cursor + colon_rel + 1 + val_lead;
                let val_end = val_start + val_trimmed.len();
                emit_config_value(
                    val_trimmed,
                    Span::new(val_start, val_end),
                    is_secret_config_key(key_unquoted),
                    config,
                    protected_idents_lower,
                    analysis,
                );
            }
        } else if !rest.is_empty() {
            // Standalone YAML sequence scalar item (e.g. `- value`)
            let val_span = Span::new(line_start + cursor, line_start + cursor + rest.len());
            emit_config_value(
                rest,
                val_span,
                false,
                config,
                protected_idents_lower,
                analysis,
            );
        }
    }
}

pub(crate) fn find_yaml_comment_start(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i = advance_escaped_char(line, i);
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' => {
                    if i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t' {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

pub(crate) fn find_yaml_key_colon(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i = advance_escaped_char(s, i);
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b':' => {
                    if i + 1 == bytes.len()
                        || bytes[i + 1] == b' '
                        || bytes[i + 1] == b'\t'
                    {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn emit_config_value(
    val_trimmed: &str,
    span: Span,
    is_secret_key: bool,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let is_quoted = val_trimmed.len() >= 2
        && ((val_trimmed.starts_with('"') && val_trimmed.ends_with('"'))
            || (val_trimmed.starts_with('\'') && val_trimmed.ends_with('\'')));
    let inner = if is_quoted {
        &val_trimmed[1..val_trimmed.len() - 1]
    } else {
        val_trimmed
    };

    if is_quoted {
        analysis.strings.push(StringSpan {
            span,
            is_raw: val_trimmed.starts_with('\''),
            is_struct_tag: false,
            has_non_ascii: !val_trimmed.is_ascii(),
        });
        analysis.tokens.push(ExtractedToken {
            span,
            text: val_trimmed.to_string(),
            kind: SymbolKind::StringLiteral,
            visibility: Visibility::Public,
            protected: false,
        });
    } else {
        let protected = is_numeric_or_bool_literal(inner)
            || wordlists::is_protected_word(&inner.to_ascii_lowercase(), &config.protected_words);
        analysis.tokens.push(ExtractedToken {
            span,
            text: val_trimmed.to_string(),
            kind: SymbolKind::ConfigValue,
            visibility: Visibility::Public,
            protected,
        });
    }

    if !is_secret_key
        && !is_numeric_or_bool_literal(inner)
        && !looks_like_secret_or_infra_literal(inner)
    {
        collect_candidate_stems(
            inner,
            config,
            protected_idents_lower,
            &mut analysis.candidate_stems,
        );
    }
}

// ============================================================================
// XML Analyzer (MyBatis mappers + Maven pom.xml + generic XML)
// ============================================================================

fn analyze_xml(
    source: &str,
    config: &Config,
    protected_idents_lower: &mut HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tag_stack: Vec<String> = Vec::new();
    let mut maven_dep_protected = false;
    let mut tag_offsets = Vec::new();

    while i < len {
        // XML comment: `<!-- ... -->`
        if source[i..].starts_with("<!--") {
            let start = i;
            let end = match source[i + 4..].find("-->") {
                Some(rel) => i + 4 + rel + 3,
                None => len,
            };
            let text = &source[start..end];
            let span = Span::new(start, end);
            analysis.comments.push(CommentSpan {
                span,
                is_block: true,
                is_doc: false,
                has_non_ascii: !text.is_ascii(),
            });
            analysis.tokens.push(ExtractedToken {
                span,
                text: text.to_string(),
                kind: SymbolKind::Comment,
                visibility: Visibility::Unknown,
                protected: false,
            });
            i = end;
            continue;
        }

        // CDATA: `<![CDATA[ ... ]]>`
        if source[i..].starts_with("<![CDATA[") {
            let start = i;
            let body_start = i + 9;
            let (body_end, end) = match source[body_start..].find("]]>") {
                Some(rel) => (body_start + rel, body_start + rel + 3),
                None => (len, len),
            };
            let text = &source[start..end];
            let span = Span::new(start, end);
            analysis.strings.push(StringSpan {
                span,
                is_raw: true,
                is_struct_tag: false,
                has_non_ascii: !text.is_ascii(),
            });
            if is_inside_mybatis_sql_tag(&tag_stack) {
                analyze_sql(
                    &source[body_start..body_end],
                    body_start,
                    config,
                    protected_idents_lower,
                    analysis,
                );
            }
            i = end;
            continue;
        }

        // Processing instruction `<?...?>` or declaration `<!DOCTYPE ...>`
        if source[i..].starts_with("<?") {
            let end = match source[i + 2..].find("?>") {
                Some(rel) => i + 2 + rel + 2,
                None => len,
            };
            i = end;
            continue;
        }
        if source[i..].starts_with("<!") {
            let end = match source[i + 2..].find('>') {
                Some(rel) => i + 2 + rel + 1,
                None => len,
            };
            i = end;
            continue;
        }

        // Closing tag `</tag>`
        if source[i..].starts_with("</") {
            let end = match source[i + 2..].find('>') {
                Some(rel) => i + 2 + rel + 1,
                None => len,
            };
            let name_end = if source[..end].ends_with('>') {
                end - 1
            } else {
                end
            };
            let close_name = source[i + 2..name_end]
                .trim()
                .to_ascii_lowercase();
            while let Some(popped) = tag_stack.pop() {
                tag_offsets.pop();
                if matches!(
                    popped.as_str(),
                    "dependency" | "parent" | "plugin" | "exclusion" | "repository"
                ) {
                    maven_dep_protected = false;
                }
                if popped == close_name {
                    break;
                }
            }
            i = end;
            continue;
        }

        // Opening or self-closing tag `<tag attr="val" ...>`
        if bytes[i] == b'<' {
            let tag_end = find_xml_tag_end(source, i);
            let tag_slice = &source[i..tag_end];
            let self_closing = tag_slice.ends_with("/>");

            let inner_start = i + 1;
            let inner_end = if self_closing {
                tag_end - 2
            } else if tag_slice.ends_with('>') {
                tag_end - 1
            } else {
                tag_end
            };

            if inner_start < inner_end {
                let inner = &source[inner_start..inner_end];
                let name_end_rel = inner
                    .find(|c: char| c.is_ascii_whitespace())
                    .unwrap_or(inner.len());
                let tag_name = inner[..name_end_rel].trim().to_ascii_lowercase();

                if !tag_name.is_empty() {
                    if !self_closing {
                        tag_stack.push(tag_name.clone());
                        tag_offsets.push(i);
                    }
                    let attrs_offset = inner_start + name_end_rel;
                    let attrs_slice = &source[attrs_offset..inner_end];
                    if tag_stack.first().map(String::as_str) == Some("mapper")
                        || (tag_stack.is_empty() && tag_name == "mapper") {
                        analysis.mybatis.get_or_insert_with(Default::default);
                    }
                    parse_xml_attributes(
                        attrs_slice,
                        attrs_offset,
                        tag_stack.first().map(String::as_str) == Some("mapper") || tag_name == "mapper",
                        config,
                        protected_idents_lower,
                        analysis,
                    );
                }
            }
            i = tag_end;
            continue;
        }

        // Text content between tags
        let text_start = i;
        while i < len && bytes[i] != b'<' {
            i += 1;
        }
        let text_slice = &source[text_start..i];
        let trimmed = text_slice.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lead = text_slice.len() - text_slice.trim_start().len();
        let val_start = text_start + lead;
        let val_end = val_start + trimmed.len();
        let val_span = Span::new(val_start, val_end);

        let curr_tag = tag_stack.last().map(|s| s.as_str()).unwrap_or("");
        let parent_tag = if tag_stack.len() >= 2 {
            tag_stack[tag_stack.len() - 2].as_str()
        } else {
            ""
        };

        if matches!(curr_tag, "groupid" | "artifactid") {
            let signal = match parent_tag {
                "project" if tag_stack.len() == 2 => Some(if curr_tag == "groupid" {
                    "pom.xml <groupId>"
                } else {
                    "pom.xml <artifactId>"
                }),
                "dependency" | "parent" | "plugin" => {
                    let ancestor = tag_stack
                        .len()
                        .checked_sub(3)
                        .and_then(|i| tag_stack.get(i))
                        .map(String::as_str);
                    if matches!(
                        (parent_tag, ancestor),
                        ("dependency", Some("dependencies"))
                            | ("parent", Some("project"))
                            | ("plugin", Some("plugins"))
                    ) {
                        let owner = tag_offsets[tag_offsets.len() - 2];
                        analysis
                            .maven_coordinates
                            .push((owner, curr_tag == "groupid", val_span));
                        if parent_tag == "parent" {
                            analysis.maven_parents.insert(owner);
                        }
                    }
                    None
                }
                _ => None,
            };
            if let Some(s) = signal {
                analysis.structural_spans.push((s.into(), val_span));
            }
        }
        if is_inside_mybatis_sql_tag(&tag_stack) {
            analyze_sql(
                text_slice,
                text_start,
                config,
                protected_idents_lower,
                analysis,
            );
        } else if curr_tag == "groupid" {
            let is_dep_scope = matches!(
                parent_tag,
                "dependency" | "parent" | "plugin" | "exclusion"
            );
            let is_ext = is_protected_java_import(trimmed, config);
            if is_dep_scope && is_ext {
                maven_dep_protected = true;
                for seg in trimmed.split(|c| c == '.' || c == '-') {
                    if !seg.is_empty() {
                        analysis.protected_identifiers.insert(seg.to_string());
                        protected_idents_lower.insert(seg.to_ascii_lowercase());
                    }
                }
            } else if parent_tag == "project" && analysis.package_name.is_none() {
                analysis.package_name = Some(trimmed.to_string());
            }
            analysis.imports.push(ImportInfo {
                raw_path: trimmed.to_string(),
                span: val_span,
                is_external_protected: is_ext,
                alias: None,
            });
            analysis.tokens.push(ExtractedToken {
                span: val_span,
                text: trimmed.to_string(),
                kind: SymbolKind::ConfigValue,
                visibility: Visibility::Public,
                protected: is_ext,
            });
            if !is_ext {
                collect_candidate_stems(
                    trimmed,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }
        } else if curr_tag == "artifactid" {
            let is_dep_scope = matches!(
                parent_tag,
                "dependency" | "parent" | "plugin" | "exclusion"
            );
            let protected = is_dep_scope && maven_dep_protected;
            if protected {
                for seg in trimmed.split(|c| c == '.' || c == '-' || c == '_') {
                    if !seg.is_empty() {
                        analysis.protected_identifiers.insert(seg.to_string());
                        protected_idents_lower.insert(seg.to_ascii_lowercase());
                    }
                }
            }
            analysis.tokens.push(ExtractedToken {
                span: val_span,
                text: trimmed.to_string(),
                kind: SymbolKind::ConfigValue,
                visibility: Visibility::Public,
                protected,
            });
            if !protected {
                collect_candidate_stems(
                    trimmed,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }
        } else {
            let protected = is_numeric_or_bool_literal(trimmed)
                || matches!(
                    curr_tag,
                    "version"
                        | "modelversion"
                        | "packaging"
                        | "scope"
                        | "optional"
                        | "java.version"
                        | "maven.compiler.source"
                        | "maven.compiler.target"
                        | "project.build.sourceencoding"
                )
                || wordlists::is_protected_word(
                    &trimmed.to_ascii_lowercase(),
                    &config.protected_words,
                );
            analysis.tokens.push(ExtractedToken {
                span: val_span,
                text: trimmed.to_string(),
                kind: SymbolKind::ConfigValue,
                visibility: Visibility::Public,
                protected,
            });
            if !protected && !looks_like_secret_or_infra_literal(trimmed) {
                collect_candidate_stems(
                    trimmed,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }
        }
    }
}

fn is_inside_mybatis_sql_tag(tag_stack: &[String]) -> bool {
    tag_stack.iter().any(|t| {
        matches!(
            t.as_str(),
            "select" | "insert" | "update" | "delete" | "sql"
        )
    })
}

fn find_xml_tag_end(source: &str, start: usize) -> usize {
    let bytes = source.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'>' => return i + 1,
                _ => {}
            }
        }
        i += 1;
    }
    bytes.len()
}

fn parse_xml_attributes(
    attrs: &str,
    base_offset: usize,
    in_mapper: bool,
    config: &Config,
    protected_idents_lower: &mut HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let bytes = attrs.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let attr_name = &attrs[name_start..i];
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || (bytes[i] != b'"' && bytes[i] != b'\'') {
            continue;
        }
        let quote = bytes[i];
        let val_start = i + 1;
        i += 1;
        while i < len && bytes[i] != quote {
            i += 1;
        }
        let val_end = i;
        if i < len {
            i += 1;
        }

        let val = &attrs[val_start..val_end];
        let val_span = Span::new(base_offset + val_start, base_offset + val_end);
        let attr_lower = attr_name.to_ascii_lowercase();
        if let Some(ref mut mapper) = analysis.mybatis {
            if in_mapper {
                match attr_lower.as_str() {
                    "namespace" if mapper.namespace.is_none() => mapper.namespace = Some(val_span),
                    "refid" | "select" | "resultmap" | "extends" => mapper.statement_refs.push(val_span),
                    _ => {}
                }
            }
        }
        if in_mapper
            && matches!(
                attr_lower.as_str(),
                "refid" | "select" | "resultmap" | "extends"
            )
        {
            // In "pkg.Mapper.base" only pkg.Mapper names a Java namespace. The
            // final ID follows the same binding policy as its declaration. Do not
            // veto the type alias just because the namespace occurs in a reference.
            let mut offset = val_span.start;
            for raw in val.split(',') {
                let reference = raw.trim();
                let start = offset + raw.len() - raw.trim_start().len();
                let end = start + reference.len();
                if let Some((ns, id)) = reference.rsplit_once('.') {
                    if !ns.is_empty()
                        && !id.is_empty()
                        && reference
                            .chars()
                            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '$'))
                    {
                        analysis
                            .java_type_values
                            .push(Span::new(start, start + ns.len()));
                        analysis
                            .java_binding_values
                            .push(Span::new(end - id.len(), end));
                    } else {
                        analysis.java_binding_values.push(Span::new(start, end));
                    }
                } else if start < end {
                    analysis.java_binding_values.push(Span::new(start, end));
                }
                offset += raw.len() + 1;
            }
        } else if in_mapper
            && matches!(
                attr_lower.as_str(),
                "property"
                    | "keyproperty"
                    | "id"
                    | "name"
                    | "test"
                    | "collection"
                    | "item"
                    | "index"
                    | "value"
            )
        {
            analysis.java_binding_values.push(val_span);
        }
        if matches!(attr_lower.as_str(), "namespace" | "resulttype") {
            analysis.structural_spans.push(("MyBatis type".into(), val_span));
        }

        if attr_lower == "xmlns"
            || attr_lower.starts_with("xmlns:")
            || attr_lower.starts_with("xsi:")
            || attr_lower == "jdbctype"
        {
            analysis.tokens.push(ExtractedToken {
                span: val_span,
                text: val.to_string(),
                kind: SymbolKind::XmlAttribute,
                visibility: Visibility::Public,
                protected: true,
            });
            continue;
        }

        let is_fqcn_attr = matches!(
            attr_lower.as_str(),
            "namespace" | "resulttype" | "parametertype" | "type" | "oftype" | "javatype" | "class"
        );
        if is_fqcn_attr && !val.is_empty() && !val.contains("://") {
            analysis.java_type_values.push(val_span);
            if let Some(ref mut mapper) = analysis.mybatis {
                if in_mapper {
                    mapper.types.push(val_span);
                }
            }
        }

        if is_fqcn_attr && val.contains('.') && !val.contains("://") {
            let is_ext = is_protected_java_import(val, config);
            if attr_lower == "namespace" && analysis.package_name.is_none() {
                analysis.package_name = Some(val.to_string());
            }
            if is_ext {
                for seg in val.split('.') {
                    if !seg.is_empty() {
                        analysis.protected_identifiers.insert(seg.to_string());
                        protected_idents_lower.insert(seg.to_ascii_lowercase());
                    }
                }
            } else {
                collect_candidate_stems(
                    val,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }
            analysis.imports.push(ImportInfo {
                raw_path: val.to_string(),
                span: val_span,
                is_external_protected: is_ext,
                alias: None,
            });
            analysis.tokens.push(ExtractedToken {
                span: val_span,
                text: val.to_string(),
                kind: SymbolKind::XmlAttribute,
                visibility: Visibility::Public,
                protected: is_ext,
            });
        } else {
            let protected = is_numeric_or_bool_literal(val)
                || wordlists::is_protected_word(&val.to_ascii_lowercase(), &config.protected_words);
            analysis.tokens.push(ExtractedToken {
                span: val_span,
                text: val.to_string(),
                kind: SymbolKind::XmlAttribute,
                visibility: Visibility::Public,
                protected,
            });
            if !protected && !looks_like_secret_or_infra_literal(val) {
                collect_candidate_stems(
                    val,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }
        }
    }
}

// ============================================================================
// Properties & .env Analyzer
// ============================================================================

fn analyze_properties(
    source: &str,
    config: &Config,
    protected: &HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    use super::properties::{visit, Entry};
    visit(source, |entry| match entry {
        Entry::Comment(span) => {
            let text = &source[span.start..span.end];
            analysis.comments.push(CommentSpan {
                span,
                is_block: false,
                is_doc: false,
                has_non_ascii: !text.is_ascii(),
            });
            analysis.tokens.push(ExtractedToken {
                span,
                text: text.into(),
                kind: SymbolKind::Comment,
                visibility: Visibility::Unknown,
                protected: false,
            });
        }
        Entry::Field {
            key,
            key_span,
            value,
        } => {
            let key_protected =
                wordlists::is_protected_word(&key.to_ascii_lowercase(), &config.protected_words);
            analysis.tokens.push(ExtractedToken {
                span: key_span,
                text: source[key_span.start..key_span.end].into(),
                kind: SymbolKind::ConfigKey,
                visibility: Visibility::Public,
                protected: key_protected,
            });
            collect_candidate_stems(&key, config, protected, &mut analysis.candidate_stems);
            if value.start < value.end {
                emit_config_value(
                    &source[value.start..value.end],
                    value,
                    is_secret_config_key(&key),
                    config,
                    protected,
                    analysis,
                );
            }
        }
    });
}

fn analyze_env(
    source: &str,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    for (line_start, line) in line_slices_with_offsets(source) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lead = line.len() - line.trim_start().len();
        if trimmed.starts_with('#') {
            let span = Span::new(line_start + lead, line_start + line.len());
            let ctext = &line[lead..];
            analysis.comments.push(CommentSpan {
                span,
                is_block: false,
                is_doc: false,
                has_non_ascii: !ctext.is_ascii(),
            });
            analysis.tokens.push(ExtractedToken {
                span,
                text: ctext.to_string(),
                kind: SymbolKind::Comment,
                visibility: Visibility::Unknown,
                protected: false,
            });
            continue;
        }

        let mut key_offset = lead;
        let mut work = &line[lead..];
        if let Some(after) = work.strip_prefix("export ") {
            let extra = after.len() - after.trim_start().len();
            key_offset += 7 + extra;
            work = after.trim_start();
        }

        let sep_pos = work.find('=');

        if let Some(sep) = sep_pos {
            let key_raw = work[..sep].trim_end();
            if !key_raw.is_empty() {
                let key_span = Span::new(
                    line_start + key_offset,
                    line_start + key_offset + key_raw.len(),
                );
                let key_protected = wordlists::is_protected_word(
                    &key_raw.to_ascii_lowercase(),
                    &config.protected_words,
                );
                analysis.tokens.push(ExtractedToken {
                    span: key_span,
                    text: key_raw.to_string(),
                    kind: SymbolKind::ConfigKey,
                    visibility: Visibility::Public,
                    protected: key_protected,
                });
                collect_candidate_stems(
                    key_raw,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }

            let val_raw = &work[sep + 1..];
            let val_lead = val_raw.len() - val_raw.trim_start().len();
            let val_trimmed = val_raw.trim();
            if !val_trimmed.is_empty() {
                let val_start = line_start + key_offset + sep + 1 + val_lead;
                let val_end = val_start + val_trimmed.len();
                emit_config_value(
                    val_trimmed,
                    Span::new(val_start, val_end),
                    is_secret_config_key(key_raw),
                    config,
                    protected_idents_lower,
                    analysis,
                );
            }
        }
    }
}

// ============================================================================
// JSON Analyzer
// ============================================================================

fn analyze_json(
    source: &str,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut last_key: Option<String> = None;

    while i < len {
        // Tolerate JSONC `//` and `/* */` comments if present.
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            let text = &source[start..i];
            let span = Span::new(start, i);
            analysis.comments.push(CommentSpan {
                span,
                is_block: false,
                is_doc: false,
                has_non_ascii: !text.is_ascii(),
            });
            analysis.tokens.push(ExtractedToken {
                span,
                text: text.to_string(),
                kind: SymbolKind::Comment,
                visibility: Visibility::Unknown,
                protected: false,
            });
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = if i + 1 < len { i + 2 } else { len };
            let text = &source[start..i];
            let span = Span::new(start, i);
            analysis.comments.push(CommentSpan {
                span,
                is_block: true,
                is_doc: false,
                has_non_ascii: !text.is_ascii(),
            });
            analysis.tokens.push(ExtractedToken {
                span,
                text: text.to_string(),
                kind: SymbolKind::Comment,
                visibility: Visibility::Unknown,
                protected: false,
            });
            continue;
        }

        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i = advance_escaped_char(source, i);
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            let end = i;
            let text = &source[start..end];
            let inner = if closed && text.len() >= 2 {
                &text[1..text.len() - 1]
            } else if text.len() >= 1 {
                &text[1..]
            } else {
                ""
            };
            let span = Span::new(start, end);

            // Look ahead past whitespace to see if this string is a JSON object key (`:`).
            let mut look = end;
            while look < len && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            let is_key = look < len && bytes[look] == b':';

            if is_key {
                let protected = wordlists::is_protected_word(
                    &inner.to_ascii_lowercase(),
                    &config.protected_words,
                );
                analysis.tokens.push(ExtractedToken {
                    span,
                    text: text.to_string(),
                    kind: SymbolKind::ConfigKey,
                    visibility: Visibility::Public,
                    protected,
                });
                collect_candidate_stems(
                    inner,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
                last_key = Some(inner.to_string());
            } else {
                analysis.strings.push(StringSpan {
                    span,
                    is_raw: false,
                    is_struct_tag: false,
                    has_non_ascii: !text.is_ascii(),
                });
                analysis.tokens.push(ExtractedToken {
                    span,
                    text: text.to_string(),
                    kind: SymbolKind::StringLiteral,
                    visibility: Visibility::Public,
                    protected: false,
                });
                let secret_key = last_key.as_deref().map_or(false, is_secret_config_key);
                if !secret_key
                    && !is_numeric_or_bool_literal(inner)
                    && !looks_like_secret_or_infra_literal(inner)
                {
                    collect_candidate_stems(
                        inner,
                        config,
                        protected_idents_lower,
                        &mut analysis.candidate_stems,
                    );
                }
            }
            continue;
        }

        if bytes[i] == b',' || bytes[i] == b'{' || bytes[i] == b'}' {
            last_key = None;
        }
        i += 1;
    }
}

// ============================================================================
// TOML Analyzer
// ============================================================================

fn analyze_toml(
    source: &str,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    for (line_start, line) in line_slices_with_offsets(source) {
        if line.trim().is_empty() {
            continue;
        }

        let comment_pos = find_toml_comment_start(line);
        let code_part = match comment_pos {
            Some(pos) => {
                let ctext = &line[pos..];
                let cspan = Span::new(line_start + pos, line_start + line.len());
                analysis.comments.push(CommentSpan {
                    span: cspan,
                    is_block: false,
                    is_doc: false,
                    has_non_ascii: !ctext.is_ascii(),
                });
                analysis.tokens.push(ExtractedToken {
                    span: cspan,
                    text: ctext.to_string(),
                    kind: SymbolKind::Comment,
                    visibility: Visibility::Unknown,
                    protected: false,
                });
                &line[..pos]
            }
            None => line,
        };

        let trimmed = code_part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lead = code_part.len() - code_part.trim_start().len();

        // Table header `[section]` or `[[array]]`
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let inner = trimmed.trim_matches(|c| c == '[' || c == ']').trim();
            let span = Span::new(line_start + lead, line_start + lead + trimmed.len());
            analysis.tokens.push(ExtractedToken {
                span,
                text: trimmed.to_string(),
                kind: SymbolKind::ConfigKey,
                visibility: Visibility::Public,
                protected: wordlists::is_protected_word(
                    &inner.to_ascii_lowercase(),
                    &config.protected_words,
                ),
            });
            collect_candidate_stems(
                inner,
                config,
                protected_idents_lower,
                &mut analysis.candidate_stems,
            );
            continue;
        }

        // Key = Value
        if let Some(eq_pos) = trimmed.find('=') {
            let key_raw = trimmed[..eq_pos].trim_end();
            let key_unquoted = key_raw.trim_matches('"').trim_matches('\'');
            let key_span = Span::new(line_start + lead, line_start + lead + key_raw.len());
            analysis.tokens.push(ExtractedToken {
                span: key_span,
                text: key_raw.to_string(),
                kind: SymbolKind::ConfigKey,
                visibility: Visibility::Public,
                protected: wordlists::is_protected_word(
                    &key_unquoted.to_ascii_lowercase(),
                    &config.protected_words,
                ),
            });
            collect_candidate_stems(
                key_unquoted,
                config,
                protected_idents_lower,
                &mut analysis.candidate_stems,
            );

            let val_part = &trimmed[eq_pos + 1..];
            let val_lead = val_part.len() - val_part.trim_start().len();
            let val_trimmed = val_part.trim();
            if !val_trimmed.is_empty() {
                let val_start = line_start + lead + eq_pos + 1 + val_lead;
                let val_end = val_start + val_trimmed.len();
                emit_config_value(
                    val_trimmed,
                    Span::new(val_start, val_end),
                    is_secret_config_key(key_unquoted),
                    config,
                    protected_idents_lower,
                    analysis,
                );
            }
        }
    }
}

fn find_toml_comment_start(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i = advance_escaped_char(line, i);
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

// ============================================================================
// go.mod Analyzer
// ============================================================================

fn analyze_go_mod(
    source: &str,
    config: &Config,
    protected_idents_lower: &mut HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let mut in_require_block = false;
    let mut in_replace_block = false;

    for (line_start, line) in line_slices_with_offsets(source) {
        // Line comment `// ...`
        let code_part = if let Some(cpos) = line.find("//") {
            let ctext = &line[cpos..];
            let cspan = Span::new(line_start + cpos, line_start + line.len());
            analysis.comments.push(CommentSpan {
                span: cspan,
                is_block: false,
                is_doc: false,
                has_non_ascii: !ctext.is_ascii(),
            });
            analysis.tokens.push(ExtractedToken {
                span: cspan,
                text: ctext.to_string(),
                kind: SymbolKind::Comment,
                visibility: Visibility::Unknown,
                protected: false,
            });
            &line[..cpos]
        } else {
            line
        };

        let trimmed = code_part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == ")" {
            in_require_block = false;
            in_replace_block = false;
            continue;
        }

        if let Some(after) = trimmed.strip_prefix("module ") {
            let mod_path = after.trim().trim_matches('"');
            if !mod_path.is_empty() {
                if let Some(rel) = code_part.find(mod_path) {
                    let span = Span::new(line_start + rel, line_start + rel + mod_path.len());
                    let is_ext = is_protected_go_import(mod_path, config);
                    analysis.package_name = Some(mod_path.to_string());
                    analysis.imports.push(ImportInfo {
                        raw_path: mod_path.to_string(),
                        span,
                        is_external_protected: is_ext,
                        alias: None,
                    });
                    analysis.tokens.push(ExtractedToken {
                        span,
                        text: mod_path.to_string(),
                        kind: SymbolKind::Package,
                        visibility: Visibility::Public,
                        protected: is_ext,
                    });
                    if !is_ext {
                        collect_candidate_stems(
                            mod_path,
                            config,
                            protected_idents_lower,
                            &mut analysis.candidate_stems,
                        );
                    }
                }
            }
            continue;
        }

        if trimmed.starts_with("require") && trimmed.ends_with('(') {
            in_require_block = true;
            continue;
        }
        if trimmed.starts_with("replace") && trimmed.ends_with('(') {
            in_replace_block = true;
            continue;
        }
        if trimmed.starts_with("go ") || trimmed.starts_with("toolchain ") {
            continue;
        }

        if let Some(after) = trimmed.strip_prefix("require ") {
            record_go_mod_dep(
                code_part,
                line_start,
                after,
                config,
                protected_idents_lower,
                analysis,
            );
            continue;
        }

        if in_require_block {
            record_go_mod_dep(
                code_part,
                line_start,
                trimmed,
                config,
                protected_idents_lower,
                analysis,
            );
            continue;
        }

        if in_replace_block || trimmed.starts_with("replace ") {
            let body = trimmed.strip_prefix("replace ").unwrap_or(trimmed);
            for side in body.split("=>") {
                record_go_mod_dep(
                    code_part,
                    line_start,
                    side.trim(),
                    config,
                    protected_idents_lower,
                    analysis,
                );
            }
        }
    }
}

fn record_go_mod_dep(
    code_part: &str,
    line_start: usize,
    spec: &str,
    config: &Config,
    protected_idents_lower: &mut HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let mod_path = match spec.split_whitespace().next() {
        Some(p) => p.trim_matches('"'),
        None => return,
    };
    if mod_path.is_empty() || mod_path.starts_with('.') || mod_path.starts_with('/') {
        return;
    }
    let rel = match code_part.find(mod_path) {
        Some(pos) => pos,
        None => return,
    };
    let span = Span::new(line_start + rel, line_start + rel + mod_path.len());
    let is_ext = is_protected_go_import(mod_path, config);

    if is_ext {
        for seg in mod_path.split(|c| c == '/' || c == '.' || c == '-') {
            if !seg.is_empty() {
                analysis.protected_identifiers.insert(seg.to_string());
                protected_idents_lower.insert(seg.to_ascii_lowercase());
            }
        }
    } else {
        collect_candidate_stems(
            mod_path,
            config,
            protected_idents_lower,
            &mut analysis.candidate_stems,
        );
    }

    analysis.imports.push(ImportInfo {
        raw_path: mod_path.to_string(),
        span,
        is_external_protected: is_ext,
        alias: None,
    });
    analysis.tokens.push(ExtractedToken {
        span,
        text: mod_path.to_string(),
        kind: SymbolKind::Import,
        visibility: Visibility::Public,
        protected: is_ext,
    });
}

// ============================================================================
// Markdown & PlainText Analyzer
// ============================================================================

fn analyze_plain_text(
    source: &str,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    analysis: &mut FileAnalysis,
) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            let text = &source[start..i];
            let protected = wordlists::is_protected_word(
                &text.to_ascii_lowercase(),
                &config.protected_words,
            );
            analysis.tokens.push(ExtractedToken {
                span: Span::new(start, i),
                text: text.to_string(),
                kind: SymbolKind::IdentifierRef,
                visibility: Visibility::Public,
                protected,
            });
            if !protected && !looks_like_secret_or_infra_literal(text) {
                collect_candidate_stems(
                    text,
                    config,
                    protected_idents_lower,
                    &mut analysis.candidate_stems,
                );
            }
            continue;
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualified_word_is_an_identifier_not_a_clause() {
        let sql = r#"SELECT t.order, t."order", 1. FROM t ORDER BY id"#;
        let analysis = ConfigTextAnalyzer::new(LanguageKind::Sql)
            .analyze(sql, Path::new("query.sql"), &Config::default());
        let preserved: Vec<&str> = analysis.sql_keywords.iter()
            .map(|span| &sql[span.start..span.end]).collect();
        assert_eq!(preserved, ["SELECT", "FROM", "ORDER", "BY"]);
    }

    #[test]
    fn mybatis_bindings_remain_identifiers_in_xml_and_cdata() {
        let xml = "<mapper><select>SELECT #{privxnote} FROM items <![CDATA[ WHERE id = #{privxid} ]]></select></mapper>";
        let analysis = ConfigTextAnalyzer::new(LanguageKind::Xml)
            .analyze(xml, Path::new("map.xml"), &Config::default());
        for name in ["privxnote", "privxid"] {
            assert!(analysis.tokens.iter().any(|t| t.kind == SymbolKind::SqlIdentifier && t.text == name));
        }
        assert!(analysis.comments.is_empty());
    }

    #[test]
    fn sql_analyzer_extracts_comments_strings_identifiers_and_stems() {
        let src = "-- 初始化发薪记录表\r\nCREATE TABLE t_payroll_record (\r\n    payroll_id VARCHAR(64) PRIMARY KEY,\r\n    subsidiary_code VARCHAR(32) NOT NULL,\r\n    status VARCHAR(16) DEFAULT 'PENDING'\r\n);\r\nCREATE INDEX idx_payroll_subsidiary ON t_payroll_record (subsidiary_code);\r\n";
        let cfg = Config::default();
        let analysis = ConfigTextAnalyzer::new(LanguageKind::Sql).analyze(
            src,
            Path::new("V1__init_payroll.sql"),
            &cfg,
        );

        assert_eq!(analysis.comments.len(), 1);
        assert!(analysis.comments[0].has_non_ascii);
        // Ensure CRLF '\r' is not included in comment span
        let comment_str = &src[analysis.comments[0].span.start..analysis.comments[0].span.end];
        assert!(!comment_str.ends_with('\r'));

        assert_eq!(analysis.strings.len(), 1);
        assert_eq!(
            &src[analysis.strings[0].span.start..analysis.strings[0].span.end],
            "'PENDING'"
        );

        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::SqlIdentifier && t.text == "t_payroll_record" && !t.protected
        }));
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::SqlIdentifier && t.text == "CREATE" && t.protected
        }));
        assert!(analysis.candidate_stems.contains("payroll"));
        assert!(analysis.candidate_stems.contains("subsidiary"));
    }

    #[test]
    fn yaml_analyzer_preserves_password_with_hash_and_urls() {
        let src = "# Application config\nspring:\n  datasource:\n    url: jdbc:postgresql://10.24.8.15:5432/acme_payroll_prod?sslmode=require\n    username: payroll_svc_rw\n    password: Pr0d#AcMe!P@y9941\nacme.payroll.batch-size: 500\nwebhook_secret: \"whsec_7xK9mP2qR5vW8yZ1aB4cD6eF0gH3jL5n\"\n";
        let cfg = Config::default();
        let analysis = ConfigTextAnalyzer::new(LanguageKind::Yaml).analyze(
            src,
            Path::new("application.yml"),
            &cfg,
        );

        // Only the top `# Application config` is a comment, NOT `#AcMe!P@y9941` inside password!
        assert_eq!(analysis.comments.len(), 1);
        assert_eq!(
            &src[analysis.comments[0].span.start..analysis.comments[0].span.end],
            "# Application config"
        );

        // Password value kept intact
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::ConfigValue && t.text == "Pr0d#AcMe!P@y9941"
        }));
        // Dotted key extracted
        assert!(analysis.tokens.iter().any(|t| {
            t.kind == SymbolKind::ConfigKey && t.text == "acme.payroll.batch-size"
        }));

        assert!(analysis.candidate_stems.contains("acme"));
        assert!(analysis.candidate_stems.contains("payroll"));
        assert!(!analysis.candidate_stems.contains("whsec"));
    }

    #[test]
    fn xml_analyzer_handles_mybatis_mapper_and_pom_xml() {
        let mybatis = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<!-- MyBatis 薪酬映射 -->
<mapper namespace="com.acme.payroll.mapper.PayrollRecordMapper">
  <resultMap id="PayrollRecordMap" type="com.acme.payroll.model.PayrollRecord">
    <result column="payroll_id" property="payrollId" jdbcType="VARCHAR"/>
    <result column="subsidiary_code" property="subsidiaryCode" jdbcType="VARCHAR"/>
  </resultMap>
  <select id="findBySubsidiary" parameterType="java.lang.String" resultType="com.acme.payroll.model.PayrollRecord">
    SELECT p.payroll_id, s.subsidiary_code
    FROM t_payroll_record p
    JOIN t_subsidiary_ledger s ON p.subsidiary_code = s.subsidiary_code
    WHERE p.subsidiary_code = #{subsidiaryCode}
  </select>
</mapper>
"#;
        let cfg = Config::default();
        let m = ConfigTextAnalyzer::new(LanguageKind::Xml).analyze(
            mybatis,
            Path::new("PayrollRecordMapper.xml"),
            &cfg,
        );

        assert_eq!(
            m.package_name.as_deref(),
            Some("com.acme.payroll.mapper.PayrollRecordMapper")
        );
        assert_eq!(m.comments.len(), 1);
        assert!(m.comments[0].has_non_ascii);
        // `java.lang.String` protected, internal FQCNs not protected
        assert!(m
            .imports
            .iter()
            .any(|i| i.raw_path == "java.lang.String" && i.is_external_protected));
        assert!(m.imports.iter().any(|i| {
            i.raw_path == "com.acme.payroll.model.PayrollRecord" && !i.is_external_protected
        }));
        assert!(m
            .tokens
            .iter()
            .any(|t| t.kind == SymbolKind::SqlIdentifier && t.text == "t_subsidiary_ledger"));
        assert!(m.candidate_stems.contains("acme"));
        assert!(m.candidate_stems.contains("payroll"));
        assert!(m.candidate_stems.contains("subsidiary"));
        assert!(m.candidate_stems.contains("ledger"));

        let pom = r#"<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme.payroll</groupId>
  <artifactId>acme-payroll-service</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.projectlombok</groupId>
      <artifactId>lombok</artifactId>
    </dependency>
  </dependencies>
</project>
"#;
        let p = ConfigTextAnalyzer::new(LanguageKind::Xml).analyze(pom, Path::new("pom.xml"), &cfg);
        assert_eq!(p.package_name.as_deref(), Some("com.acme.payroll"));
        assert!(p
            .tokens
            .iter()
            .any(|t| t.text == "com.acme.payroll" && !t.protected));
        assert!(p
            .tokens
            .iter()
            .any(|t| t.text == "acme-payroll-service" && !t.protected));
        assert!(p
            .tokens
            .iter()
            .any(|t| t.text == "org.springframework.boot" && t.protected));
        assert!(p
            .tokens
            .iter()
            .any(|t| t.text == "spring-boot-starter-web" && t.protected));
        assert!(p.candidate_stems.contains("acme"));
        assert!(p.candidate_stems.contains("payroll"));
        assert!(!p.candidate_stems.contains("projectlombok"));
    }

    #[test]
    fn go_mod_analyzer_protects_external_deps_and_maps_internal_module() {
        let src = r#"module git.acme-corp.internal/finops/payroll-gateway

go 1.22

// Third-party dependencies
require (
	gopkg.in/yaml.v3 v3.0.1
	github.com/gin-gonic/gin v1.9.1
	git.acme-corp.internal/finops/subsidiary-sdk v0.4.0
)
"#;
        let cfg = Config::default();
        let analysis =
            ConfigTextAnalyzer::new(LanguageKind::GoMod).analyze(src, Path::new("go.mod"), &cfg);

        assert_eq!(
            analysis.package_name.as_deref(),
            Some("git.acme-corp.internal/finops/payroll-gateway")
        );
        assert!(analysis.imports.iter().any(|i| {
            i.raw_path == "gopkg.in/yaml.v3" && i.is_external_protected
        }));
        assert!(analysis.imports.iter().any(|i| {
            i.raw_path == "github.com/gin-gonic/gin" && i.is_external_protected
        }));
        assert!(analysis.imports.iter().any(|i| {
            i.raw_path == "git.acme-corp.internal/finops/subsidiary-sdk"
                && !i.is_external_protected
        }));
        for imp in &analysis.imports {
            assert_eq!(&src[imp.span.start..imp.span.end], imp.raw_path);
        }
        assert!(analysis.candidate_stems.contains("acme"));
        assert!(analysis.candidate_stems.contains("finops"));
        assert!(analysis.candidate_stems.contains("payroll"));
        assert!(analysis.candidate_stems.contains("subsidiary"));
        assert!(!analysis.candidate_stems.contains("gin"));
        assert!(!analysis.candidate_stems.contains("gonic"));
    }

    #[test]
    fn properties_env_json_toml_analyzers_extract_keys_values_and_comments() {
        let cfg = Config::default();

        let props = "# Payroll settings\nacme.payroll.retry=3\nacme.subsidiary.mode=strict\n";
        let pa = ConfigTextAnalyzer::new(LanguageKind::Properties).analyze(
            props,
            Path::new("app.properties"),
            &cfg,
        );
        assert_eq!(pa.comments.len(), 1);
        assert!(pa.candidate_stems.contains("acme"));
        assert!(pa.candidate_stems.contains("payroll"));
        assert!(pa.candidate_stems.contains("subsidiary"));

        let env = "export PAYROLL_LEDGER_MODE=\"active\"\nPAYROLL_API_SECRET=\"sk_live_12345\"\n";
        let ea = ConfigTextAnalyzer::new(LanguageKind::Env).analyze(env, Path::new(".env"), &cfg);
        assert!(ea.candidate_stems.contains("payroll"));
        assert!(ea.candidate_stems.contains("ledger"));
        assert!(!ea.candidate_stems.contains("sk"));

        let json = r#"{"payrollService": {"subsidiaryCode": "HQ", "apiToken": "secret_xyz"}}"#;
        let ja =
            ConfigTextAnalyzer::new(LanguageKind::Json).analyze(json, Path::new("cfg.json"), &cfg);
        assert!(ja.candidate_stems.contains("payroll"));
        assert!(ja.candidate_stems.contains("subsidiary"));
        assert!(!ja.candidate_stems.contains("xyz"));

        let toml = "# Config\n[payroll_ledger]\nsubsidiary_limit = 50\n";
        let ta =
            ConfigTextAnalyzer::new(LanguageKind::Toml).analyze(toml, Path::new("cfg.toml"), &cfg);
        assert_eq!(ta.comments.len(), 1);
        assert!(ta.candidate_stems.contains("payroll"));
        assert!(ta.candidate_stems.contains("ledger"));
        assert!(ta.candidate_stems.contains("subsidiary"));

        // Byte-exact span invariant across all config analyzers
        for (src, a) in [(props, pa), (env, ea), (json, ja), (toml, ta)] {
            for tok in &a.tokens {
                assert_eq!(
                    &src[tok.span.start..tok.span.end],
                    tok.text,
                    "span mismatch for config token {:?}",
                    tok
                );
            }
        }
    }

    #[test]
    fn xml_mybatis_dynamic_tags_and_cdata_sql_spans() {
        let xml = "<mapper namespace=\"com.acme.payroll.mapper.PayrollMapper\">\r\n  <select id=\"searchPayrolls\" resultType=\"com.acme.payroll.model.PayrollRecord\">\r\n    SELECT payroll_id FROM t_payroll_record\r\n    <where>\r\n      <if test=\"subsidiaryCode != null\">\r\n        AND subsidiary_code = #{subsidiaryCode}\r\n        AND base_salary <![CDATA[ >= ]]> #{minSalary}\r\n      </if>\r\n    </where>\r\n  </select>\r\n</mapper>\r\n";
        let cfg = Config::default();
        let a = ConfigTextAnalyzer::new(LanguageKind::Xml).analyze(
            xml,
            Path::new("PayrollMapper.xml"),
            &cfg,
        );
        assert!(a.candidate_stems.contains("acme"));
        assert!(a.candidate_stems.contains("payroll"));
        assert!(a.candidate_stems.contains("subsidiary"));
        assert!(a.candidate_stems.contains("salary"));
        for tok in &a.tokens {
            assert_eq!(
                &xml[tok.span.start..tok.span.end],
                tok.text,
                "span mismatch for XML token {:?}",
                tok
            );
        }

        // Malformed unclosed XML tags ending in multi-byte CJK must never panic
        let malformed = "<mapper attr=\"中文</中文";
        let _ = ConfigTextAnalyzer::new(LanguageKind::Xml).analyze(
            malformed,
            Path::new("broken.xml"),
            &cfg,
        );

        // Backslash immediately before multi-byte CJK inside quoted strings across SQL/YAML/JSON/TOML
        let _ = ConfigTextAnalyzer::new(LanguageKind::Sql).analyze(
            "SELECT 'a\\中文' FROM t_payroll_record;",
            Path::new("q.sql"),
            &cfg,
        );
        let _ = ConfigTextAnalyzer::new(LanguageKind::Yaml).analyze(
            "note: \"a\\中文\" # 备注\n",
            Path::new("a.yml"),
            &cfg,
        );
        let _ = ConfigTextAnalyzer::new(LanguageKind::Json).analyze(
            "{\"note\": \"a\\中文\"}",
            Path::new("a.json"),
            &cfg,
        );
        let _ = ConfigTextAnalyzer::new(LanguageKind::Toml).analyze(
            "note = \"a\\中文\" # 备注\n",
            Path::new("a.toml"),
            &cfg,
        );

        // Unterminated quoted strings ending in multi-byte UTF-8 (E9) must never panic
        let unfinished_json = "{\"x\":\"猫";
        let ja = ConfigTextAnalyzer::new(LanguageKind::Json).analyze(
            unfinished_json,
            Path::new("unfinished.json"),
            &cfg,
        );
        assert!(ja.strings.iter().any(|s| s.has_non_ascii));
        for tok in &ja.tokens {
            assert_eq!(&unfinished_json[tok.span.start..tok.span.end], tok.text);
        }

        let _ = ConfigTextAnalyzer::new(LanguageKind::Sql).analyze(
            "SELECT '猫",
            Path::new("unfinished.sql"),
            &cfg,
        );
        let _ = ConfigTextAnalyzer::new(LanguageKind::Yaml).analyze(
            "x: \"猫",
            Path::new("unfinished.yml"),
            &cfg,
        );
        let _ = ConfigTextAnalyzer::new(LanguageKind::Toml).analyze(
            "x = \"猫",
            Path::new("unfinished.toml"),
            &cfg,
        );
        let _ = ConfigTextAnalyzer::new(LanguageKind::Properties).analyze(
            "x=\"猫",
            Path::new("unfinished.properties"),
            &cfg,
        );
        let _ = ConfigTextAnalyzer::new(LanguageKind::Xml).analyze(
            "<a b=\"猫",
            Path::new("unfinished.xml"),
            &cfg,
        );
    }
}
