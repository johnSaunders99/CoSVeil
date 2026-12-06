//! Language-specific static analysis, tokenization, and offline wordlist support.
//!
//! Provides the [`LanguageAnalyzer`] trait, file classification, analyzer dispatch,
//! protected import predicates for Java & Go, and embedded offline wordlists.

pub mod config_text;
pub mod go;
pub mod java;
pub(crate) mod literals;
pub(crate) mod properties;
pub mod python;
pub mod proto;
pub mod wordlists;

pub use go::{is_go_compiler_directive, is_protected_go_import};
pub use java::is_protected_java_import;

use crate::config::Config;
use crate::types::{is_likely_binary, FileAnalysis, LanguageKind, Span};
use crate::vault::{is_cosveil_l1_placeholder, is_cosveil_l3_symbol};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

/// Unified language analyzer contract for Java, Go, and synchronized config/text formats.
pub trait LanguageAnalyzer: Send + Sync {
    /// Primary language kind handled by this analyzer.
    fn kind(&self) -> LanguageKind;

    /// Analyze a UTF-8 file buffer and extract imports, declarations, tokens, comments,
    /// string literals, protected external identifiers, and candidate business stems.
    fn analyze(&self, source: &str, rel_path: &Path, config: &Config) -> FileAnalysis;

    /// Return true if an import/module path belongs to stdlib or a protected external library
    /// that MUST NEVER be renamed.
    fn is_protected_import(&self, import_path: &str, config: &Config) -> bool;
}

/// Classify a file using its path and raw bytes (binary sniffing takes precedence).
pub fn classify_file(path: &Path, bytes: &[u8]) -> LanguageKind {
    let by_path = LanguageKind::from_path(path);
    if by_path == LanguageKind::Binary || is_likely_binary(bytes) {
        LanguageKind::Binary
    } else {
        by_path
    }
}

/// Construct the appropriate [`LanguageAnalyzer`] for a [`LanguageKind`].
pub fn analyzer_for(kind: LanguageKind) -> Box<dyn LanguageAnalyzer> {
    match kind {
        LanguageKind::Java => Box::new(java::JavaAnalyzer),
        LanguageKind::Go => Box::new(go::GoAnalyzer),
        LanguageKind::Python => Box::new(python::PythonAnalyzer),
        LanguageKind::Proto => Box::new(proto::ProtoAnalyzer),
        other => Box::new(config_text::ConfigTextAnalyzer::new(other)),
    }
}

/// Convenience helper: analyze a UTF-8 file by path and content.
pub fn analyze_file(source: &str, rel_path: &Path, config: &Config) -> FileAnalysis {
    let kind = LanguageKind::from_path(rel_path);
    let mut analysis = analyzer_for(kind).analyze(source, rel_path, config);
    for sp in python::manifest::syntax(rel_path, source) {
        analysis
            .structural_spans
            .push(("Python packaging key".into(), sp));
    }
    if matches!(kind, LanguageKind::Java | LanguageKind::Go | LanguageKind::Python) {
        config_text::embedded_sql_keywords(source, &mut analysis, config);
    }
    analysis
}

/// Programming-language namespaces are not hostnames. Restrict the exemption
/// to a parser-confirmed, contiguous dotted identifier; never cover comments,
/// an arbitrary option value, a URL, a Go import host, or a secret detector.
pub(crate) fn namespace_spans(src: &str, a: &FileAnalysis) -> Vec<Span> {
    use crate::types::SymbolKind;
    a.tokens.iter().filter(|t| t.kind == SymbolKind::Package ||
        (a.language == Some(LanguageKind::Java) && t.kind == SymbolKind::Import)).map(|t| t.span)
        .chain(a.structural_spans.iter().filter(|(k,_)| k == "Protobuf Java package").map(|(_,s)| *s))
        .filter(|s| src[s.start..s.end].trim_end_matches(".*").split('.').all(|part| {
            let mut b = part.bytes();
            b.next().map_or(false, |c| c.is_ascii_alphabetic() || c == b'_') && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })).collect()
}

/// Collect exact byte spans of AST member-access selector identifiers (e.g., `a.zorbix`,
/// `this.zorbix`, `a.helper()`, `A::foo`, Go `a.zorbix`, Go struct literal `A{zorbix: ...}`)
/// that cannot reference a local variable or parameter and MUST NOT receive file-local L3 renames.
pub fn collect_member_selector_spans(source: &str, kind: LanguageKind) -> BTreeSet<Span> {
    match kind {
        LanguageKind::Java => java::collect_java_member_selector_spans(source),
        LanguageKind::Go => go::collect_go_member_selector_spans(source),
        _ => BTreeSet::new(),
    }
}

/// Split an identifier or structured string into word segments respecting delimiters
/// (`_`, `-`, `.`, `/`, `:`, whitespace, punctuation) as well as `camelCase`, `PascalCase`,
/// and acronym boundaries (`PayrollID`, `HTTPPayrollClient`, `getPayrollURL`, `isPayrollOK`).
pub(crate) fn split_ident_segments(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Advance to start of next ASCII alphanumeric run.
        while i < len && !bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let run_start = i;
        while i < len && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let run_end = i;
        if run_start == run_end {
            continue;
        }

        // Split the alphanumeric run on camelCase / PascalCase / acronym transitions.
        let mut seg_start = run_start;
        for j in (run_start + 1)..run_end {
            let prev = bytes[j - 1];
            let curr = bytes[j];
            let next = if j + 1 < run_end {
                Some(bytes[j + 1])
            } else {
                None
            };

            let split_here = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
                || (prev.is_ascii_digit() && curr.is_ascii_uppercase())
                || (prev.is_ascii_uppercase()
                    && curr.is_ascii_uppercase()
                    && next.map_or(false, |n| n.is_ascii_lowercase()));

            if split_here {
                out.push(input[seg_start..j].to_string());
                seg_start = j;
            }
        }
        out.push(input[seg_start..run_end].to_string());
    }

    out
}

/// Lightweight English singularizer for candidate stem normalization inside analyzers.
pub(crate) fn light_singularize(word_lower: &str) -> String {
    if word_lower.len() >= 5 && word_lower.ends_with("ies") {
        let mut s = String::with_capacity(word_lower.len() - 2);
        s.push_str(&word_lower[..word_lower.len() - 3]);
        s.push('y');
        return s;
    }
    if word_lower.len() >= 5
        && (word_lower.ends_with("shes")
            || word_lower.ends_with("ches")
            || word_lower.ends_with("xes")
            || word_lower.ends_with("zes")
            || word_lower.ends_with("uses"))
    {
        return word_lower[..word_lower.len() - 2].to_string();
    }
    if word_lower.len() >= 4
        && word_lower.ends_with('s')
        && !word_lower.ends_with("ss")
        && !word_lower.ends_with("us")
        && !word_lower.ends_with("is")
        && !word_lower.ends_with("ops")
    {
        return word_lower[..word_lower.len() - 1].to_string();
    }
    word_lower.to_string()
}

/// Heuristic filter to avoid extracting noise/random chunks from secret, JWT, PEM, email,
/// or high-entropy string literals during candidate stem discovery.
pub(crate) fn looks_like_secret_or_infra_literal(text: &str) -> bool {
    let t = text.trim();
    if t.is_empty() {
        return true;
    }
    if is_cosveil_l1_placeholder(t) || is_cosveil_l3_symbol(t) {
        return true;
    }
    if t.contains("-----BEGIN")
        || t.contains("AKIA")
        || t.contains("eyJhbG")
        || t.contains("sk_live_")
        || t.contains("sk_test_")
        || t.contains("whsec_")
        || t.contains("Bearer ")
        || t.contains("bearer ")
        || t.contains('@')
    {
        return true;
    }
    // Skip URLs with schemes (`http://`, `https://`, `jdbc:`, `postgres://`) so hostnames/passwords
    // aren't misclassified as stems (L1 handles those; DB/path stems appear in keys/SQL/code).
    if t.contains("://") {
        return true;
    }
    false
}

/// Extract normalized lowercase candidate business stems from a non-protected identifier or text
/// segment, filtering out protected vocabulary, stdlib/keywords, synthetic fake stems, and noise.
pub(crate) fn collect_candidate_stems(
    text: &str,
    config: &Config,
    protected_idents_lower: &HashSet<String>,
    out: &mut BTreeSet<String>,
) {
    let trimmed = text.trim();
    if trimmed.is_empty() || is_cosveil_l1_placeholder(trimmed) || is_cosveil_l3_symbol(trimmed) {
        return;
    }

    for seg in split_ident_segments(trimmed) {
        if seg.is_empty() || !seg.is_ascii() {
            continue;
        }
        let lower = seg.to_ascii_lowercase();

        if config.force_anonymize_stems.contains(&lower) {
            out.insert(lower);
            continue;
        }

        // Only consider purely alphabetic words >= 3 chars for automatic discovery so
        // hex digests, random API tokens, and numeric versions don't pollute candidates.
        if lower.len() < 3 || !lower.bytes().all(|b| b.is_ascii_alphabetic()) {
            continue;
        }

        if protected_idents_lower.contains(&lower)
            || wordlists::is_protected_word(&lower, &config.protected_words)
            || wordlists::is_synthetic_fake_stem(&lower)
        {
            continue;
        }

        let singular = light_singularize(&lower);
        if config.force_anonymize_stems.contains(&singular) {
            out.insert(singular);
            continue;
        }
        if singular.len() < 3
            || protected_idents_lower.contains(&singular)
            || wordlists::is_protected_word(&singular, &config.protected_words)
            || wordlists::is_synthetic_fake_stem(&singular)
        {
            continue;
        }

        out.insert(singular);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_ident_segments_preserves_acronyms_and_delimiters() {
        assert_eq!(split_ident_segments("PayrollID"), vec!["Payroll", "ID"]);
        assert_eq!(split_ident_segments("PayrollDTO"), vec!["Payroll", "DTO"]);
        assert_eq!(
            split_ident_segments("HTTPPayrollClient"),
            vec!["HTTP", "Payroll", "Client"]
        );
        assert_eq!(
            split_ident_segments("getPayrollURL"),
            vec!["get", "Payroll", "URL"]
        );
        assert_eq!(
            split_ident_segments("XMLPayrollParser"),
            vec!["XML", "Payroll", "Parser"]
        );
        assert_eq!(
            split_ident_segments("isPayrollOK"),
            vec!["is", "Payroll", "OK"]
        );
        assert_eq!(
            split_ident_segments("t_payroll_record"),
            vec!["t", "payroll", "record"]
        );
        assert_eq!(
            split_ident_segments("acme-payroll-service"),
            vec!["acme", "payroll", "service"]
        );
        assert_eq!(
            split_ident_segments("PAYROLL_STATUS_PENDING"),
            vec!["PAYROLL", "STATUS", "PENDING"]
        );
    }

    #[test]
    fn classify_and_dispatch_analyzers() {
        assert_eq!(
            classify_file(Path::new("App.java"), b"public class App {}"),
            LanguageKind::Java
        );
        assert_eq!(
            classify_file(Path::new("ledger.go"), b"package payroll"),
            LanguageKind::Go
        );
        assert_eq!(
            classify_file(Path::new("go.mod"), b"module example.com/app"),
            LanguageKind::GoMod
        );
        assert_eq!(
            classify_file(Path::new("fake.java"), &[0x00, 0xFF, 0xFE, 0x89]),
            LanguageKind::Binary
        );
        assert_eq!(analyzer_for(LanguageKind::Java).kind(), LanguageKind::Java);
        assert_eq!(analyzer_for(LanguageKind::Go).kind(), LanguageKind::Go);
        assert_eq!(analyzer_for(LanguageKind::Sql).kind(), LanguageKind::Sql);
    }
}
