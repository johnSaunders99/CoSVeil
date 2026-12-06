//! Discovery-only schema evidence in embedded SQL. Offsets are in the original Python file.
use crate::types::{FileAnalysis, Span, SymbolKind};
use once_cell::sync::Lazy;
use regex::Regex;

pub(crate) fn embedded(body: &str, base: usize, sql: &FileAnalysis, out: &mut Vec<(String, Span)>) {
    static RELATION: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r#"(?i)\b(CREATE\s+(?:TABLE|VIEW)(?:\s+IF\s+NOT\s+EXISTS)?|FROM|JOIN|INTO|UPDATE)\s+(?:["\x60\[]?[A-Za-z_][A-Za-z_0-9]*["\x60\]]?\s*\.\s*)*["\x60\[]?([A-Za-z_][A-Za-z_0-9]*)"#).unwrap()
    });
    for c in RELATION.captures_iter(body) {
        let at = base + c.get(0).unwrap().start();
        if !sql.sql_keywords.iter().any(|sp| sp.start == at) {
            continue;
        }
        let name = c.get(2).unwrap();
        out.push((
            "Python SQL relation".into(),
            Span::new(base + name.start(), base + name.end()),
        ));
        let op = c[1].to_ascii_lowercase();
        if op.starts_with("create") && op.split_whitespace().nth(1) == Some("table") {
            columns(body, base, name.end(), sql, out);
        }
    }
}
fn columns(
    body: &str,
    base: usize,
    mut i: usize,
    sql: &FileAnalysis,
    out: &mut Vec<(String, Span)>,
) {
    let b = body.as_bytes();
    if b.get(i).map_or(false, |ch| b"\"]\x60".contains(ch)) {
        i += 1;
    }
    while b.get(i).map_or(false, u8::is_ascii_whitespace) {
        i += 1;
    }
    if b.get(i) != Some(&b'(') {
        return;
    }
    i += 1;
    let mut depth = 1usize;
    let mut first = true;
    let mut idx = sql.tokens.partition_point(|t| t.span.start < base + i);
    while i < b.len() && depth > 0 {
        if let Some(t) = sql.tokens.get(idx) {
            if t.span.start == base + i {
                if first && depth == 1 && t.kind == SymbolKind::SqlIdentifier {
                    let quoted = i > 0 && b"[\x60\"".contains(&b[i - 1]);
                    let constraint = matches!(
                        t.text.to_ascii_lowercase().as_str(),
                        "constraint" | "primary" | "foreign" | "check" | "unique"
                    );
                    if (quoted || !constraint)
                        && t.text
                            .bytes()
                            .all(|x| x.is_ascii_alphanumeric() || x == b'_')
                    {
                        out.push(("Python schema field".into(), t.span));
                    }
                }
                if t.kind != SymbolKind::Comment {
                    first = false;
                }
                i = t.span.end - base;
                idx += 1;
                continue;
            }
        }
        match b[i] {
            b'(' => {
                depth += 1;
                first = false;
            }
            b')' => depth -= 1,
            b',' if depth == 1 => first = true,
            _ => (),
        }
        i += 1;
    }
}
