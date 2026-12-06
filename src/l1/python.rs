//! Typed Python credential contexts. Protect data without eating a type annotation,
//! an f-string expression or a string delimiter. No Python interpreter is involved.
use super::*;

#[derive(Default)]
pub(super) struct Regions {
    passages: Vec<Span>,
    data: Vec<Span>,
}
/// A comment/docstring can hold a weak, unquoted credential too. Only match key/value
/// prose within a literal range; never reinterpret an annotation or function argument.
fn text_fields(part: &str, sp: Span, fields: &mut Fields) {
    static KV: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r#"(?i)(?:^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*[:=][ \t]*(?:"((?:\\.|[^"\\\r\n])+)"|'((?:\\.|[^'\\\r\n])+)'|([^\s"'{}\x60,;)\]]+))"#).unwrap()
    });
    for c in KV.captures_iter(&part[sp.start..sp.end]) {
        let key = &c[1];
        if !is_credential_name(key) {
            continue;
        }
        if let Some(m) = c.get(2).or_else(|| c.get(3)).or_else(|| c.get(4)) {
            let raw = m.as_str();
            if !is_env_placeholder(raw)
                && !is_cosveil_l1_placeholder(raw)
                && !is_trivial_non_secret_word(raw)
            {
                fields.values.push(CredentialField {
                    span: Span::new(sp.start + m.start(), sp.start + m.end()),
                    password: is_password_key(key),
                    numeric: false,
                });
            }
        }
    }
}
pub(super) fn collect(part: &str, offset: usize, fields: &mut Fields) {
    use crate::lang::python;
    if let Some(t) = python::tree(part) {
        // A broken snippet still gets the ordinary text detectors (fail closed).
        if !t.root_node().has_error() {
            fields
                .python
                .passages
                .push(Span::new(offset, offset + part.len()));
        }
        python::visit(t.root_node(), |n| {
            if n.kind() == "comment" {
                text_fields(part, python::span(n), fields);
                fields
                    .python
                    .data
                    .push(Span::new(n.start_byte() + offset, n.end_byte() + offset));
            }
            if n.kind() == "string" {
                let key = python::credential_key(n, part).filter(|s| is_credential_name(s));
                for sp in python::literal_parts(n) {
                    text_fields(part, sp, fields);
                    fields
                        .python
                        .data
                        .push(Span::new(sp.start + offset, sp.end + offset));
                    let s = &part[sp.start..sp.end];
                    if let Some(key) = key {
                        if !s.trim().is_empty()
                            && !is_cosveil_l1_placeholder(s)
                            && !is_env_placeholder(s)
                        {
                            fields.values.push(CredentialField {
                                span: sp,
                                password: is_password_key(key),
                                numeric: false,
                            });
                        }
                    }
                }
            } else if matches!(n.kind(), "integer" | "float") {
                if let Some(key) = python::credential_key(n, part).filter(|s| is_credential_name(s))
                {
                    fields.uncertain(is_password_key(key),"cannot reversibly mask a numeric Python credential; use a string secret reference or exclude the file");
                    fields.values.push(CredentialField {
                        span: python::span(n),
                        password: is_password_key(key),
                        numeric: true,
                    });
                }
            }
        });
    }
}
impl Regions {
    pub(super) fn entropy_candidates(
        &self,
        content: &str,
        config: &Config,
        candidates: &mut Vec<CandidateMatch>,
    ) {
        // Triple-quoted prose, # comments and literal f-string fragments do not always
        // have adjacent quote delimiters. Inspect bounded token runs, never expressions.
        static PY_TOKEN: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z0-9_+/=.-]{16,}").unwrap());
        for sp in &self.data {
            for m in PY_TOKEN.find_iter(&content[sp.start..sp.end]) {
                if looks_like_high_entropy_secret(m.as_str(), config) {
                    candidates.push(CandidateMatch {
                        priority: 6,
                        span: Span::new(sp.start + m.start(), sp.start + m.end()),
                        category: L1Category::Secret,
                        raw: m.as_str().into(),
                    });
                }
            }
        }
    }
    fn in_python(&self, s: Span) -> bool {
        let i = self.passages.partition_point(|p| p.end <= s.start);
        self.passages.get(i).map_or(false, |p| p.start <= s.start)
    }
    fn data_at(&self, pos: usize) -> Option<&Span> {
        let i = self.data.partition_point(|s| s.start <= pos);
        self.data.get(i.checked_sub(1)?).filter(|s| pos < s.end)
    }
    pub(super) fn clip(&mut self, content: &str, candidates: &mut Vec<CandidateMatch>) {
        // A match beginning in literal text must end before the next interpolation.
        self.data.sort_unstable();
        candidates.retain_mut(|c| {
            if !self.in_python(c.span) {
                return true;
            }
            if let Some(s) = self.data_at(c.span.start) {
                if c.span.end > s.end {
                    c.span.end = s.end;
                    c.raw = content[c.span.start..c.span.end].into();
                }
                !c.raw.is_empty() && !is_cosveil_l1_placeholder(&c.raw)
            } else {
                matches!(c.category, L1Category::AwsKey | L1Category::Jwt)
                    || (c.priority == 2
                        && c.category == L1Category::Secret
                        && RE_KNOWN_SECRET_PREFIX.is_match(&c.raw))
            }
        });
    }
}
