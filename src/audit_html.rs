//! A passive HTML certificate. Only typed counts and presentation-safe labels
//! enter the redacted document; do not serialize AuditReport or unknown words.
use crate::audit::{Coverage, REDACTED_SNIPPET};
use crate::types::{AuditFinding, AuditReport, FindingCategory as C, Result, Severity};
use std::collections::BTreeMap;
use std::fmt::{self, Display, Write};
use std::path::Path;

struct Html<'a>(&'a str);
impl Display for Html<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars() {
            match c {
                '&' => f.write_str("&amp;")?,
                '<' => f.write_str("&lt;")?,
                '>' => f.write_str("&gt;")?,
                '"' => f.write_str("&quot;")?,
                '\'' => f.write_str("&#39;")?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

fn category(c: C) -> &'static str {
    match c {
        C::VaultLeak => "vault_leak",
        C::HighEntropySecret | C::AwsKey | C::JwtToken | C::PrivateKey => "secret",
        C::ConnectionSecret => "credential",
        C::EmailAddress | C::LocalPath => "pii",
        C::InternalIp | C::InternalDomain => "internal_infra",
        C::NonAsciiText => "non_ascii_text",
        C::UnknownVocabulary => "unknown_vocabulary",
        C::OpaqueBinary => "opaque_binary",
        C::Symlink => "symlink",
        C::GitHistoryLeak => "git_history_leak",
    }
}
const SEVERITIES: &[(Severity, &str)] = &[
    (Severity::Critical, "Critical"),
    (Severity::High, "High"),
    (Severity::Medium, "Medium"),
    (Severity::Low, "Low"),
];

fn basename(path: &Path) -> String {
    let resolved;
    let name = if let Some(n) = path.file_name() {
        Some(n)
    } else {
        resolved = path.canonicalize().ok();
        resolved.as_deref().and_then(Path::file_name)
    };
    name.map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Workspace".into())
}

fn render(report: &AuditReport, coverage: &Coverage, snippets: bool) -> String {
    let mut html = String::from("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light dark\"><title>CoSVeil · Privacy audit</title><style>");
    html.push_str(include_str!("audit_html.css"));
    let name = basename(&report.target_dir);
    let label = if !snippets && coverage.private_label(&name) {
        "[private target]"
    } else {
        &name
    };
    let (state, badge, verdict) = if report.passed {
        ("pass", "PASS", "No blocking findings")
    } else {
        ("fail", "FAIL", "Findings need review")
    };
    let score = report.risk_score.min(100);
    let mut groups: BTreeMap<(Severity, &str), Vec<&AuditFinding>> = BTreeMap::new();
    for finding in &report.findings {
        groups
            .entry((finding.severity, category(finding.category)))
            .or_default()
            .push(finding);
    }
    write!(html, "</style></head><body class=\"{}\"><main><header><div class=\"mast\"><b>CoSVeil</b><span>Privacy engineering · v{}</span></div><p class=\"eyebrow\">Offline inspection certificate</p><h1>Privacy audit</h1><p class=\"target\">Target <bdi>{}</bdi></p></header>", state, Html(crate::VERSION), Html(label)).unwrap();
    write!(html, "<section class=\"summary\" aria-label=\"Audit result\"><div><span class=\"badge\">{}</span><h2>{}</h2></div><div class=\"risk\"><label for=\"risk\">Risk score <b>{}<small> / 100</small></b></label><meter id=\"risk\" min=\"0\" max=\"100\" value=\"{}\">{} / 100</meter><div class=\"scale\"><span>0 · Low</span><span>100 · High</span></div></div></section>", badge, verdict, score, score, score).unwrap();
    write!(html, "<dl class=\"metrics\"><div><dt>Files inspected</dt><dd>{}</dd></div><div><dt>Opaque files skipped</dt><dd>{}</dd></div><div><dt>Total findings</dt><dd>{}</dd></div></dl>", report.files_scanned, coverage.opaque_skipped, report.findings.len()).unwrap();
    html.push_str("<section aria-labelledby=\"findings\"><p class=\"eyebrow\">Inspection detail</p><h2 id=\"findings\">Findings</h2><p class=\"mode\">");
    html.push_str(if snippets { "Local inspection copy · Source snippets are visible. Do not share this copy without review." } else { "Redacted copy · Source lines and sensitive location names are withheld." });
    html.push_str("</p>");
    if groups.is_empty() {
        html.push_str("<p class=\"empty\">No findings were recorded for this audit.</p>");
    } else {
        let mut locations = BTreeMap::new();
        for &(severity, label) in SEVERITIES {
            let rows: usize = groups
                .range((severity, "")..)
                .take_while(|((s, _), _)| *s == severity)
                .map(|(_, v)| v.len())
                .sum();
            if rows == 0 {
                continue;
            }
            write!(html, "<h3>{} <span>{}</span></h3><div class=\"table-wrap\"><table aria-label=\"{} findings\"><thead><tr><th scope=\"col\">Location</th><th scope=\"col\">Detector</th><th scope=\"col\">Evidence</th></tr></thead>", label, rows, label).unwrap();
            for ((_, group), rows) in groups
                .range((severity, "")..)
                .take_while(|((s, _), _)| *s == severity)
            {
                write!(html, "<tbody><tr class=\"group\"><th colspan=\"3\" scope=\"rowgroup\">{} <small>({})</small></th></tr>", Html(group), rows.len()).unwrap();
                for f in rows {
                    // Never feed free-form messages or the unknown-vocabulary list
                    // to the shareable view: both can contain source-derived words.
                    let id = locations.len() + 1;
                    let location = locations.entry(&f.file).or_insert_with(|| {
                        if !snippets && coverage.private_label(&f.file) {
                            format!("[private file {}]", id)
                        } else {
                            f.file.clone()
                        }
                    });
                    write!(html, "<tr><td><bdi>{}</bdi>", Html(location)).unwrap();
                    if f.line != 0 {
                        write!(html, "<small>Line {}</small>", f.line).unwrap();
                    }
                    write!(html, "</td><td>{}", Html(&f.category.to_string())).unwrap();
                    if snippets {
                        write!(html, "<small>{}</small>", Html(&f.message)).unwrap();
                    }
                    write!(
                        html,
                        "</td><td><code>{}</code></td></tr>",
                        Html(if snippets {
                            &f.snippet
                        } else {
                            REDACTED_SNIPPET
                        })
                    )
                    .unwrap();
                }
                html.push_str("</tbody>");
            }
            html.push_str("</table></div>");
        }
    }
    html.push_str("</section><footer><b>Scope of this certificate</b><p>Counts describe the working tree at inspection time. Approved opaque files are counted as skipped, never as inspected. Keep the Git database local and audit the exact copy intended for handoff.</p></footer></main></body></html>\n");
    html
}

pub(crate) fn write(
    path: &Path,
    report: &AuditReport,
    coverage: &Coverage,
    snippets: bool,
    inputs: &[Option<&Path>],
) -> Result<()> {
    crate::output::write(path, render(report, coverage, snippets).as_bytes(), inputs, &[&report.target_dir])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn untrusted_labels_and_evidence_are_text_in_every_mode() {
        // Model hostile path bytes directly: Windows cannot create such a filename.
        let payload = "<script>alert(1)</script>&\"'";
        let raw = "SensitiveCanary84829";
        let report = AuditReport {
            target_dir: Path::new("private-parent").join("target<unsafe>"),
            files_scanned: 1,
            risk_score: 50,
            passed: false,
            findings: vec![AuditFinding {
                severity: Severity::Critical,
                category: C::AwsKey,
                file: payload.into(),
                line: 1,
                message: format!("{} {}", payload, raw),
                snippet: format!("{} {}", payload, raw),
            }],
            unknown_vocabulary: [raw.to_owned()].into_iter().collect::<BTreeSet<_>>(),
        };
        for local in [false, true] {
            let html = render(&report, &Coverage::default(), local);
            assert!(html.contains("target&lt;unsafe&gt;"));
            assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;&amp;&quot;&#39;"));
            assert!(!html.contains("<script>") && !html.contains("private-parent"));
            assert_eq!(html.contains(raw), local);
            assert_eq!(html.contains(REDACTED_SNIPPET), !local);
        }
    }
}
