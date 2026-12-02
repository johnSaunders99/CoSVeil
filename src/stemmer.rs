//! Identifier tokenization, casing/acronym fidelity, singular/plural morphology, and
//! Go visibility-preserving stem replacement.
//!
//! Owned by the `engine` worker.

use crate::types::{IdentifierSegment, SegmentCase};
use crate::vault::{is_cosveil_l1_placeholder, is_cosveil_l3_symbol, Vault};

/// Delimiter characters recognized inside compound identifiers and path-like tokens.
fn is_ident_delimiter(c: char) -> bool {
    matches!(c, '_' | '-' | '.' | '/' | ':' | '$')
}

/// Classify the casing of an alphanumeric identifier segment.
fn detect_segment_case(raw: &str) -> SegmentCase {
    let mut has_upper = false;
    let mut has_lower = false;
    let mut first_letter_upper: Option<bool> = None;

    for b in raw.bytes() {
        if b.is_ascii_uppercase() {
            has_upper = true;
            if first_letter_upper.is_none() {
                first_letter_upper = Some(true);
            }
        } else if b.is_ascii_lowercase() {
            has_lower = true;
            if first_letter_upper.is_none() {
                first_letter_upper = Some(false);
            }
        }
    }

    if has_upper && !has_lower {
        SegmentCase::Upper
    } else if first_letter_upper == Some(true) && has_lower {
        SegmentCase::Title
    } else {
        SegmentCase::Lower
    }
}

/// Split a pure alphanumeric chunk (no delimiters) into camelCase / PascalCase / acronym segments.
///
/// Examples:
/// - `PayrollID` -> `["Payroll", "ID"]`
/// - `PayrollDTO` -> `["Payroll", "DTO"]`
/// - `HTTPPayrollClient` -> `["HTTP", "Payroll", "Client"]`
/// - `getPayrollURL` -> `["get", "Payroll", "URL"]`
/// - `XMLPayrollParser` -> `["XML", "Payroll", "Parser"]`
/// - `isPayrollOK` -> `["is", "Payroll", "OK"]`
/// - `PayrollIDs` -> `["Payroll", "IDs"]`
/// - `org1Controller` -> `["org1", "Controller"]`
/// - `HTTP2Client` -> `["HTTP2", "Client"]`
fn split_alnum_chunk(chunk: &str) -> Vec<&str> {
    if chunk.is_empty() {
        return Vec::new();
    }
    let bytes = chunk.as_bytes();
    let n = bytes.len();
    let mut parts = Vec::new();
    let mut start = 0usize;

    let mut i = 1usize;
    while i < n {
        let prev = bytes[i - 1];
        let curr = bytes[i];

        let mut should_split = false;

        if prev.is_ascii_lowercase() && curr.is_ascii_uppercase() {
            // camelCase boundary: `get|Payroll`, `Payroll|ID`, `is|Payroll`
            should_split = true;
        } else if prev.is_ascii_digit() && curr.is_ascii_uppercase() {
            // digit-to-Upper boundary: `org1|Controller`, `v1|Payroll`, `HTTP2|Client`
            should_split = true;
        } else if prev.is_ascii_uppercase()
            && curr.is_ascii_uppercase()
            && i + 1 < n
            && bytes[i + 1].is_ascii_lowercase()
        {
            // Acronym-to-Title boundary: `HTTP|Payroll`, `XML|Payroll`, `I|Payroll`
            // Guard pluralized acronyms like `IDs`, `DTOs`, `URLs`, `APIs`:
            // if the lowercase tail starting at `i + 1` is ONLY a single `'s'`
            // (followed by end-of-chunk or uppercase), keep `IDs` together instead of `I` + `Ds`.
            let is_plural_acronym_tail = bytes[i + 1] == b's'
                && (i + 2 == n || !bytes[i + 2].is_ascii_lowercase());
            if !is_plural_acronym_tail {
                should_split = true;
            }
        }

        if should_split {
            parts.push(&chunk[start..i]);
            start = i;
        }
        i += 1;
    }

    if start < n {
        parts.push(&chunk[start..]);
    }
    parts
}

/// Split an identifier into morphological segments preserving camelCase, PascalCase,
/// snake_case, SCREAMING_SNAKE_CASE, kebab-case, dot/slash delimiters, and acronym boundaries
/// (e.g. `PayrollID`, `HTTPPayrollClient`, `getPayrollURL`, `XMLPayrollParser`, `isPayrollOK`).
pub fn split_identifier(ident: &str) -> Vec<IdentifierSegment> {
    if ident.is_empty() {
        return Vec::new();
    }

    let mut segments = Vec::new();
    let mut pending_delim: Option<char> = None;
    let mut chunk_start: Option<usize> = None;

    for (idx, ch) in ident.char_indices() {
        if is_ident_delimiter(ch) {
            if let Some(start) = chunk_start.take() {
                push_chunk_segments(&ident[start..idx], pending_delim.take(), &mut segments);
            }
            pending_delim = Some(ch);
        } else if chunk_start.is_none() {
            chunk_start = Some(idx);
        }
    }

    if let Some(start) = chunk_start {
        push_chunk_segments(&ident[start..], pending_delim.take(), &mut segments);
    }

    segments
}

fn push_chunk_segments(
    chunk: &str,
    first_delim: Option<char>,
    out: &mut Vec<IdentifierSegment>,
) {
    let sub_parts = split_alnum_chunk(chunk);
    for (idx, raw) in sub_parts.into_iter().enumerate() {
        let lower = raw.to_ascii_lowercase();
        let (normalized, is_plural) = singularize(&lower);
        let case = detect_segment_case(raw);
        out.push(IdentifierSegment {
            raw: raw.to_string(),
            normalized,
            case,
            is_plural,
            delimiter_before: if idx == 0 { first_delim } else { None },
        });
    }
}

/// Words ending in `s` that are already singular or invariant and must NOT be stripped.
const INVARIANT_ENDING_IN_S: &[&str] = &[
    "alias",
    "always",
    "analysis",
    "atlas",
    "axis",
    "basis",
    "besides",
    "bias",
    "bonus",
    "business",
    "campus",
    "canvas",
    "chaos",
    "class",
    "consensus",
    "cors",
    "corpus",
    "cosmos",
    "crisis",
    "devops",
    "diagnosis",
    "equals",
    "exists",
    "finops",
    "focus",
    "genesis",
    "gitops",
    "gross",
    "https",
    "ibatis",
    "jenkins",
    "kubernetes",
    "millis",
    "minus",
    "mlops",
    "modulus",
    "mybatis",
    "nacos",
    "netops",
    "news",
    "nexus",
    "perhaps",
    "plus",
    "postgres",
    "radius",
    "redis",
    "secops",
    "series",
    "species",
    "status",
    "sysops",
    "thesis",
    "this",
    "towards",
    "travis",
    "unless",
    "versus",
    "virus",
    "whereas",
];

/// Words ending in `-ches` whose singular ends in `-che` (so strip only `'s'`, not `"es"`).
const CHE_SILENT_E_PLURALS: &[&str] = &["aches", "avalanches", "caches", "niches", "psyches"];

/// Words ending in `-uses` / `-ases` / `-ises` whose singular ends in `-us` / `-as` / `-is`
/// (so strip `"es"`, not just `'s'`).
const SIBILANT_US_AS_PLURALS: &[&str] = &[
    "aliases",
    "atlases",
    "biases",
    "bonuses",
    "buses",
    "campuses",
    "canvases",
    "censuses",
    "consensuses",
    "corpuses",
    "focuses",
    "nexuses",
    "statuses",
    "viruses",
];

fn is_ascii_vowel(b: u8) -> bool {
    matches!(b, b'a' | b'e' | b'i' | b'o' | b'u')
}

/// Convert a lowercase English word to `(singular, was_plural)`.
///
/// Guards short words (`<= 3` chars) and singular words ending in `ss`, `us`, `is`, `ous`,
/// plus common technical/invariant singulars (`class`, `status`, `bonus`, `redis`, `bus`,
/// `finops`, `postgres`, `mybatis`).
pub fn singularize(word_lower: &str) -> (String, bool) {
    let w = word_lower.trim();
    if w.len() <= 3 || !w.ends_with('s') {
        return (w.to_string(), false);
    }

    if INVARIANT_ENDING_IN_S.contains(&w) {
        return (w.to_string(), false);
    }

    // Never strip singular words ending in `ss`, `us`, `is`, `ous`, `ias`, `ois`
    if w.ends_with("ss")
        || w.ends_with("us")
        || w.ends_with("is")
        || w.ends_with("ous")
        || w.ends_with("ias")
        || w.ends_with("ois")
    {
        return (w.to_string(), false);
    }

    // `*ops` domain nouns like `bizops`, `dataops`, `aiops`
    if w.len() >= 5 && w.ends_with("ops") {
        let prefix = &w[..w.len() - 3];
        if matches!(
            prefix,
            "dev" | "fin" | "sec" | "sys" | "net" | "biz" | "ml" | "git" | "data" | "ai" | "it"
        ) {
            return (w.to_string(), false);
        }
    }

    // 1. `-ies` -> `-y` when preceded by a consonant (`subsidiaries` -> `subsidiary`, `entries` -> `entry`)
    if w.len() > 4 && w.ends_with("ies") {
        let before = w.as_bytes()[w.len() - 4];
        if !is_ascii_vowel(before) {
            let mut sing = String::with_capacity(w.len() - 2);
            sing.push_str(&w[..w.len() - 3]);
            sing.push('y');
            return (sing, true);
        }
    }

    // 2. Explicit `-us`/`-as` + `-es` plurals (`statuses` -> `status`, `bonuses` -> `bonus`, `aliases` -> `alias`)
    if SIBILANT_US_AS_PLURALS.contains(&w) {
        return (w[..w.len() - 2].to_string(), true);
    }

    // 3. `-ches` with silent `e` singular (`caches` -> `cache`)
    if CHE_SILENT_E_PLURALS.contains(&w) {
        return (w[..w.len() - 1].to_string(), true);
    }

    // 4. Sibilant `-es` plurals (`batches` -> `batch`, `taxes` -> `tax`, `classes` -> `class`,
    //    `addresses` -> `address`, `hashes` -> `hash`, `buzzes` -> `buzz`)
    if w.len() > 4
        && (w.ends_with("sses")
            || w.ends_with("shes")
            || w.ends_with("ches")
            || w.ends_with("xes")
            || w.ends_with("zzes"))
    {
        return (w[..w.len() - 2].to_string(), true);
    }

    // 5. Regular `-s` plural (`payrolls` -> `payroll`, `services` -> `service`, `velriks` -> `velrik`)
    (w[..w.len() - 1].to_string(), true)
}

/// Convert a lowercase singular English word to its plural form.
///
/// Examples:
/// - `subsidiary` -> `subsidiaries`
/// - `entry` -> `entries`
/// - `batch` -> `batches`
/// - `bonus` -> `bonuses`
/// - `status` -> `statuses`
/// - `class` -> `classes`
/// - `tax` -> `taxes`
/// - `payroll` -> `payrolls`
pub fn pluralize(singular_lower: &str) -> String {
    let w = singular_lower.trim();
    if w.is_empty() {
        return String::new();
    }
    let bytes = w.as_bytes();
    let len = bytes.len();

    // Consonant + `y` -> `ies`
    if len >= 2 && bytes[len - 1] == b'y' && !is_ascii_vowel(bytes[len - 2]) {
        let mut out = String::with_capacity(len + 2);
        out.push_str(&w[..len - 1]);
        out.push_str("ies");
        return out;
    }

    // Sibilant endings -> `+ es`
    if w.ends_with('s')
        || w.ends_with('x')
        || w.ends_with('z')
        || w.ends_with("ch")
        || w.ends_with("sh")
    {
        return format!("{}es", w);
    }

    format!("{}s", w)
}

/// Apply [`SegmentCase`] (`Lower`, `Title`, or `Upper`) to a lowercase ASCII word.
pub fn apply_segment_case(word_lower: &str, case: SegmentCase) -> String {
    match case {
        SegmentCase::Lower => word_lower.to_ascii_lowercase(),
        SegmentCase::Upper => word_lower.to_ascii_uppercase(),
        SegmentCase::Title => {
            let mut chars = word_lower.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut out = String::with_capacity(word_lower.len());
                    out.push(first.to_ascii_uppercase());
                    for c in chars {
                        out.push(c.to_ascii_lowercase());
                    }
                    out
                }
            }
        }
    }
}

/// Split trailing ASCII digits from a lowercase segment (`"payroll2"` -> `("payroll", "2")`).
fn split_trailing_digits(s: &str) -> (&str, &str) {
    let bytes = s.as_bytes();
    let mut split_at = bytes.len();
    while split_at > 0 && bytes[split_at - 1].is_ascii_digit() {
        split_at -= 1;
    }
    (&s[..split_at], &s[split_at..])
}

/// Enforce Go exported/unexported first-letter visibility invariant when requested.
fn enforce_go_visibility(original: &str, mapped: String) -> String {
    let orig_first = match original.chars().next() {
        Some(c) if c.is_ascii_alphabetic() => c,
        _ => return mapped,
    };
    let mut chars = mapped.chars();
    let mapped_first = match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => c,
        _ => return mapped,
    };
    let fixed_first = if orig_first.is_ascii_uppercase() {
        mapped_first.to_ascii_uppercase()
    } else {
        mapped_first.to_ascii_lowercase()
    };
    if fixed_first == mapped_first {
        return mapped;
    }
    let mut out = String::with_capacity(mapped.len());
    out.push(fixed_first);
    out.push_str(chars.as_str());
    out
}

/// Look up a single lowercase segment in the forward direction (`original -> fake`).
fn forward_lookup_segment(lower: &str, vault: &Vault) -> Option<String> {
    if vault.forward_protected.contains(lower) || vault.forward_protected.contains(&singularize(lower).0) {
        return None;
    }
    // 1. Exact singular stem match (longest/exact stem always wins, e.g. `payrolltax` vs `payroll`).
    if let Some(fake) = vault.stems.get_forward(lower) {
        return Some(fake.to_string());
    }

    // 2. Exact observed plural match stored on any StemEntry (covers irregular plurals too).
    for entry in vault.stem_entries.values() {
        if let Some(ref orig_pl) = entry.original_plural {
            if orig_pl == lower {
                return Some(entry.fake_plural.clone());
            }
        }
    }

    // 3. Morphological singularize check (`payrolls` -> `payroll` -> `velriks`,
    //    `subsidiaries` -> `subsidiary` -> `torveks`).
    let (sing, was_plural) = singularize(lower);
    if was_plural {
        if let Some(entry) = vault.stem_entries.get(&sing) {
            return Some(entry.fake_plural.clone());
        }
        if let Some(fake) = vault.stems.get_forward(&sing) {
            return Some(format!("{}s", fake));
        }
    }

    None
}

/// Look up a single lowercase segment in the reverse direction (`fake -> original`).
fn reverse_lookup_segment(lower: &str, vault: &Vault) -> Option<String> {
    if let Some((entry, is_plural)) = vault.reverse_lookup_stem(lower) {
        if is_plural {
            let restored = entry
                .original_plural
                .clone()
                .unwrap_or_else(|| pluralize(&entry.original));
            return Some(restored);
        } else {
            return Some(entry.original.clone());
        }
    }
    None
}

/// Map a single alphanumeric sub-segment either forward or reverse, preserving exact case
/// and trailing digits when appropriate.
fn map_sub_segment(raw: &str, vault: &Vault, forward: bool) -> String {
    let lower = raw.to_ascii_lowercase();
    let case = detect_segment_case(raw);

    let direct = if forward {
        forward_lookup_segment(&lower, vault)
    } else {
        reverse_lookup_segment(&lower, vault)
    };
    if let Some(mapped_lower) = direct {
        return apply_segment_case(&mapped_lower, case);
    }

    // Fallback: handle identifier segments with numeric suffixes like `payroll2` <-> `velrik2`
    // (only when the full segment itself wasn't a mapped stem like pinned `org1`).
    let (base, digits) = split_trailing_digits(&lower);
    if !digits.is_empty() && base.len() >= 2 {
        let base_match = if forward {
            forward_lookup_segment(base, vault)
        } else {
            reverse_lookup_segment(base, vault)
        };
        if let Some(mapped_base) = base_match {
            let cased = apply_segment_case(&mapped_base, case);
            return format!("{}{}", cased, digits);
        }
    }

    // Unmapped segment: preserve original text 100% verbatim (keeps acronyms, mixed case, etc.).
    raw.to_string()
}

/// Returns true iff `ident`'s exact spelling is losslessly reconstructible from a single
/// [`SegmentCase`] (`Lower`, `Title`, or `Upper`). Mixed-case compounds like `payrollTax` or
/// `PayrollTax` return `false` so they are NEVER collapsed onto `payrolltax` / `Payrolltax`.
fn is_single_case_segment(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    let case = detect_segment_case(ident);
    apply_segment_case(&lower, case) == ident
}

/// Losslessly transform an identifier segment-by-segment, preserving every delimiter byte
/// (including repeated delimiters like `V1__init_payroll` or leading/trailing `_`).
fn transform_identifier_lossless(
    ident: &str,
    vault: &Vault,
    preserve_go_visibility: bool,
    forward: bool,
) -> String {
    if ident.is_empty()
        || is_cosveil_l1_placeholder(ident)
        || is_cosveil_l3_symbol(ident)
    {
        return ident.to_string();
    }

    // Fast path: check if the entire identifier (when pure alphanumeric AND a single pure case
    // class — e.g. `payrolltax`, `Payrolltax`, `PAYROLLTAX`, NEVER mixed-case `payrollTax` or
    // `PayrollTax`) is itself a direct stem. This prevents collapsing distinct fields such as
    // `payrollTax` vs `payrolltax` onto one shadow identifier while preserving longest-match
    // lookup for single-case compound stems.
    if !ident.chars().any(is_ident_delimiter) && is_single_case_segment(ident) {
        let lower = ident.to_ascii_lowercase();
        let whole = if forward {
            forward_lookup_segment(&lower, vault)
        } else {
            reverse_lookup_segment(&lower, vault)
        };
        if let Some(mapped_lower) = whole {
            let cased = apply_segment_case(&mapped_lower, detect_segment_case(ident));
            return if preserve_go_visibility {
                enforce_go_visibility(ident, cased)
            } else {
                cased
            };
        }
    }

    let mut out = String::with_capacity(ident.len());
    let mut chunk_start: Option<usize> = None;

    for (idx, ch) in ident.char_indices() {
        if is_ident_delimiter(ch) {
            if let Some(start) = chunk_start.take() {
                for sub in split_alnum_chunk(&ident[start..idx]) {
                    out.push_str(&map_sub_segment(sub, vault, forward));
                }
            }
            out.push(ch);
        } else if chunk_start.is_none() {
            chunk_start = Some(idx);
        }
    }

    if let Some(start) = chunk_start {
        for sub in split_alnum_chunk(&ident[start..]) {
            out.push_str(&map_sub_segment(sub, vault, forward));
        }
    }

    if preserve_go_visibility {
        enforce_go_visibility(ident, out)
    } else {
        out
    }
}

/// Forward-map a single identifier using stem mappings in `vault`.
///
/// When `preserve_go_visibility` is true, guarantees the first ASCII letter preserves
/// exported (uppercase) vs unexported (lowercase) casing.
pub fn forward_map_identifier(ident: &str, vault: &Vault, preserve_go_visibility: bool) -> String {
    transform_identifier_lossless(ident, vault, preserve_go_visibility, true)
}

/// Reverse-map an identifier from shadow code back to original domain stems, including
/// newly AI-invented compound identifiers containing mapped fake stems.
pub fn reverse_map_identifier(ident: &str, vault: &Vault, preserve_go_visibility: bool) -> String {
    transform_identifier_lossless(ident, vault, preserve_go_visibility, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn test_vault() -> Vault {
        let mut vault = Vault::new_deterministic("stemmer-test-seed");
        let forbidden = BTreeSet::new();
        vault
            .register_pinned_stem("payroll", "velrik", Some("payrolls"), &forbidden)
            .unwrap();
        vault
            .register_pinned_stem("subsidiary", "torvek", Some("subsidiaries"), &forbidden)
            .unwrap();
        vault
            .register_pinned_stem("acme", "nalvor", None, &forbidden)
            .unwrap();
        vault
            .register_pinned_stem("bonus", "calvik", Some("bonuses"), &forbidden)
            .unwrap();
        vault
            .register_pinned_stem("batch", "fenrik", Some("batches"), &forbidden)
            .unwrap();
        vault
            .register_pinned_stem("pay", "brenik", None, &forbidden)
            .unwrap();
        vault
            .register_pinned_stem("payrolltax", "darvel", None, &forbidden)
            .unwrap();
        vault
    }

    #[test]
    fn split_identifier_handles_all_casings_and_acronyms() {
        let segs = |s: &str| -> Vec<(String, SegmentCase, Option<char>)> {
            split_identifier(s)
                .into_iter()
                .map(|seg| (seg.raw, seg.case, seg.delimiter_before))
                .collect()
        };

        assert_eq!(
            segs("PayrollID"),
            vec![
                ("Payroll".to_string(), SegmentCase::Title, None),
                ("ID".to_string(), SegmentCase::Upper, None),
            ]
        );
        assert_eq!(
            segs("PayrollDTO"),
            vec![
                ("Payroll".to_string(), SegmentCase::Title, None),
                ("DTO".to_string(), SegmentCase::Upper, None),
            ]
        );
        assert_eq!(
            segs("HTTPPayrollClient"),
            vec![
                ("HTTP".to_string(), SegmentCase::Upper, None),
                ("Payroll".to_string(), SegmentCase::Title, None),
                ("Client".to_string(), SegmentCase::Title, None),
            ]
        );
        assert_eq!(
            segs("getPayrollURL"),
            vec![
                ("get".to_string(), SegmentCase::Lower, None),
                ("Payroll".to_string(), SegmentCase::Title, None),
                ("URL".to_string(), SegmentCase::Upper, None),
            ]
        );
        assert_eq!(
            segs("XMLPayrollParser"),
            vec![
                ("XML".to_string(), SegmentCase::Upper, None),
                ("Payroll".to_string(), SegmentCase::Title, None),
                ("Parser".to_string(), SegmentCase::Title, None),
            ]
        );
        assert_eq!(
            segs("isPayrollOK"),
            vec![
                ("is".to_string(), SegmentCase::Lower, None),
                ("Payroll".to_string(), SegmentCase::Title, None),
                ("OK".to_string(), SegmentCase::Upper, None),
            ]
        );
        assert_eq!(
            segs("PAYROLL_STATUS_PENDING"),
            vec![
                ("PAYROLL".to_string(), SegmentCase::Upper, None),
                ("STATUS".to_string(), SegmentCase::Upper, Some('_')),
                ("PENDING".to_string(), SegmentCase::Upper, Some('_')),
            ]
        );
        assert_eq!(
            segs("payroll-service"),
            vec![
                ("payroll".to_string(), SegmentCase::Lower, None),
                ("service".to_string(), SegmentCase::Lower, Some('-')),
            ]
        );
        assert_eq!(
            segs("PayrollIDs"),
            vec![
                ("Payroll".to_string(), SegmentCase::Title, None),
                ("IDs".to_string(), SegmentCase::Title, None),
            ]
        );
    }

    #[test]
    fn singularize_and_pluralize_morphology() {
        assert_eq!(singularize("subsidiaries"), ("subsidiary".to_string(), true));
        assert_eq!(singularize("entries"), ("entry".to_string(), true));
        assert_eq!(singularize("batches"), ("batch".to_string(), true));
        assert_eq!(singularize("bonuses"), ("bonus".to_string(), true));
        assert_eq!(singularize("statuses"), ("status".to_string(), true));
        assert_eq!(singularize("payrolls"), ("payroll".to_string(), true));
        assert_eq!(singularize("taxes"), ("tax".to_string(), true));
        assert_eq!(singularize("caches"), ("cache".to_string(), true));
        assert_eq!(singularize("services"), ("service".to_string(), true));
        assert_eq!(singularize("classes"), ("class".to_string(), true));

        // Invariants & short words MUST NOT be mangled
        assert_eq!(singularize("class"), ("class".to_string(), false));
        assert_eq!(singularize("status"), ("status".to_string(), false));
        assert_eq!(singularize("bonus"), ("bonus".to_string(), false));
        assert_eq!(singularize("redis"), ("redis".to_string(), false));
        assert_eq!(singularize("bus"), ("bus".to_string(), false));
        assert_eq!(singularize("finops"), ("finops".to_string(), false));
        assert_eq!(singularize("mybatis"), ("mybatis".to_string(), false));
        assert_eq!(singularize("is"), ("is".to_string(), false));

        assert_eq!(pluralize("subsidiary"), "subsidiaries");
        assert_eq!(pluralize("entry"), "entries");
        assert_eq!(pluralize("batch"), "batches");
        assert_eq!(pluralize("bonus"), "bonuses");
        assert_eq!(pluralize("status"), "statuses");
        assert_eq!(pluralize("payroll"), "payrolls");
        assert_eq!(pluralize("gateway"), "gateways");
        assert_eq!(pluralize("velrik"), "velriks");
    }

    #[test]
    fn forward_and_reverse_casing_acronym_and_plural_roundtrip() {
        let vault = test_vault();
        let cases = &[
            ("PayrollService", "VelrikService"),
            ("payrollService", "velrikService"),
            ("payroll_service", "velrik_service"),
            ("PAYROLL_SERVICE", "VELRIK_SERVICE"),
            ("payroll-service", "velrik-service"),
            ("Payroll", "Velrik"),
            ("payroll", "velrik"),
            ("PAYROLL", "VELRIK"),
            ("PayrollID", "VelrikID"),
            ("PayrollDTO", "VelrikDTO"),
            ("HTTPPayrollClient", "HTTPVelrikClient"),
            ("getPayrollURL", "getVelrikURL"),
            ("XMLPayrollParser", "XMLVelrikParser"),
            ("isPayrollOK", "isVelrikOK"),
            ("payrolls", "velriks"),
            ("Payrolls", "Velriks"),
            ("PAYROLLS", "VELRIKS"),
            ("getPayrolls", "getVelriks"),
            ("list_payrolls", "list_velriks"),
            ("subsidiary", "torvek"),
            ("subsidiaries", "torveks"),
            ("getSubsidiariesByPayroll", "getTorveksByVelrik"),
            ("bonuses", "calviks"),
            ("batches", "fenriks"),
            ("V1__init_payroll", "V1__init_velrik"),
            ("com.acme.payroll.controller", "com.nalvor.velrik.controller"),
        ];

        for &(orig, expected_shadow) in cases {
            let fwd = forward_map_identifier(orig, &vault, false);
            assert_eq!(fwd, expected_shadow, "forward failed for '{}'", orig);
            let rev = reverse_map_identifier(&fwd, &vault, false);
            assert_eq!(rev, orig, "reverse failed for '{}' -> '{}'", orig, fwd);
        }
    }

    #[test]
    fn token_boundary_and_longest_match_safety() {
        let vault = test_vault();

        // Unrelated words containing `pay` as substring MUST NEVER be corrupted
        assert_eq!(forward_map_identifier("repay", &vault, false), "repay");
        assert_eq!(forward_map_identifier("display", &vault, false), "display");
        assert_eq!(forward_map_identifier("payment", &vault, false), "payment");

        // Overlapping stems `pay`, `payroll`, `payrolltax` resolve cleanly
        assert_eq!(forward_map_identifier("pay", &vault, false), "brenik");
        assert_eq!(forward_map_identifier("payroll", &vault, false), "velrik");
        assert_eq!(forward_map_identifier("payrolltax", &vault, false), "darvel");
        assert_eq!(
            forward_map_identifier("PayrolltaxService", &vault, false),
            "DarvelService"
        );
        assert_eq!(
            reverse_map_identifier("DarvelService", &vault, false),
            "PayrolltaxService"
        );

        // E6: Distinct mixed-case `payrollTax` / `PayrollTax` MUST NOT collapse onto `payrolltax`!
        let mut only_compound = Vault::new_deterministic("e6-seed");
        only_compound
            .register_pinned_stem("payrolltax", "velrik", None, &BTreeSet::new())
            .unwrap();
        let f_lower = forward_map_identifier("payrolltax", &only_compound, false);
        let f_camel = forward_map_identifier("payrollTax", &only_compound, false);
        let f_pascal = forward_map_identifier("PayrollTax", &only_compound, false);
        assert_eq!(f_lower, "velrik");
        assert_eq!(f_camel, "payrollTax");
        assert_eq!(f_pascal, "PayrollTax");
        assert_ne!(f_lower, f_camel);
        assert_eq!(reverse_map_identifier(&f_lower, &only_compound, false), "payrolltax");
        assert_eq!(reverse_map_identifier(&f_camel, &only_compound, false), "payrollTax");
        assert_eq!(reverse_map_identifier(&f_pascal, &only_compound, false), "PayrollTax");

        // When BOTH `payroll` and `payrolltax` are mapped, `payrollTax` splits cleanly into `payroll` + `Tax`
        let f_both_lower = forward_map_identifier("payrolltax", &vault, false);
        let f_both_camel = forward_map_identifier("payrollTax", &vault, false);
        assert_eq!(f_both_lower, "darvel");
        assert_eq!(f_both_camel, "velrikTax");
        assert_ne!(f_both_lower, f_both_camel);
        assert_eq!(reverse_map_identifier(&f_both_lower, &vault, false), "payrolltax");
        assert_eq!(reverse_map_identifier(&f_both_camel, &vault, false), "payrollTax");
    }

    #[test]
    fn ai_invented_compounds_and_go_visibility_preservation() {
        let vault = test_vault();

        // Newly AI-invented identifiers containing mapped fake stems
        assert_eq!(
            reverse_map_identifier("validateVelrikFenrik", &vault, false),
            "validatePayrollBatch"
        );
        assert_eq!(
            reverse_map_identifier("MAX_VELRIK_RETRY", &vault, false),
            "MAX_PAYROLL_RETRY"
        );
        assert_eq!(
            reverse_map_identifier("VelrikAuditHelper", &vault, false),
            "PayrollAuditHelper"
        );
        assert_eq!(
            reverse_map_identifier("ValidateVelrikSummary", &vault, true),
            "ValidatePayrollSummary"
        );
        assert_eq!(
            reverse_map_identifier("formatVelrikAuditKey", &vault, true),
            "formatPayrollAuditKey"
        );
        assert_eq!(
            reverse_map_identifier("VelrikBatchID", &vault, true),
            "PayrollBatchID"
        );
        assert_eq!(
            reverse_map_identifier("torveksCount", &vault, true),
            "subsidiariesCount"
        );

        // Exported vs unexported Go visibility guaranteed
        let exp = forward_map_identifier("PayrollLedger", &vault, true);
        assert!(exp.starts_with(|c: char| c.is_ascii_uppercase()));
        let unexp = forward_map_identifier("payrollCache", &vault, true);
        assert!(unexp.starts_with(|c: char| c.is_ascii_lowercase()));

        // CoSVeil L1 / L3 placeholders untouched
        assert_eq!(
            forward_map_identifier("COSVEIL_SECRET_000001", &vault, false),
            "COSVEIL_SECRET_000001"
        );
        assert_eq!(
            reverse_map_identifier("CvSym123456", &vault, true),
            "CvSym123456"
        );
    }
}
