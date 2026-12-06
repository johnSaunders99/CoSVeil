//! Strict, text-only unified diff reader. Headers cannot be reinterpreted by a shell
//! or by Git. Hunk counts delimit data (a removed line can itself start with "---").
use crate::types::{CosveilError, Result};
use std::collections::BTreeSet;

pub(super) fn bad(why: &str) -> CosveilError {
    CosveilError::Config(format!("ingest: {}", why))
}
pub(super) fn portable(path: &str) -> bool {
    path.split('/').all(|p| {
        let base = p.split('.').next().unwrap_or("").to_ascii_uppercase();
        !p.is_empty()
            && !crate::slice::forbidden_component(p)
            && p != "."
            && p != ".."
            && !p
                .to_ascii_lowercase()
                .starts_with(".cosveil-backup-ingest-")
            && !p.starts_with(' ')
            && p.chars()
                .all(|c| c.is_alphanumeric() || "._- +@()[],$=".contains(c))
            && !matches!(
                base.as_str(),
                "CON" | "NUL" | "PRN" | "AUX" | "CONIN$" | "CONOUT$"
            )
            && !["COM", "LPT"].iter().any(|s| {
                base.strip_prefix(s).map_or(false, |n| {
                    matches!(
                        n,
                        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                })
            })
    })
}
#[derive(PartialEq, Clone, Copy)]
pub(super) enum Action {
    Modify,
    Add,
    Delete,
}
pub(crate) struct Section<'a> {
    pub path: String,
    action: Action,
    hunks: Vec<Hunk<'a>>,
}
struct Hunk<'a> {
    old_at: usize,
    new_at: usize,
    lines: Vec<(u8, &'a str, bool)>, // action, content, terminated by a newline
}
fn range(s: &str, prefix: char) -> Option<(usize, usize)> {
    let s = s.strip_prefix(prefix)?;
    let (a, n) = s.split_once(',').unwrap_or((s, "1"));
    if ![a, n]
        .iter()
        .all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let (a, n) = (a.parse::<usize>().ok()?, n.parse::<usize>().ok()?);
    Some((if n == 0 { a } else { a.checked_sub(1)? }, n))
}
fn path_header<'a>(s: &'a str, prefix: &str) -> Result<Option<&'a str>> {
    let raw = s
        .strip_prefix(prefix)
        .ok_or_else(|| bad("expected a ---/+++ file header pair"))?;
    // Standard diff -u timestamps are separated by a TAB. Git uses a trailing TAB
    // for unquoted filenames containing spaces. No escape or quote decoding.
    let path = raw.split('\t').next().unwrap();
    if path == "/dev/null" {
        return Ok(None);
    }
    if !portable(path) {
        return Err(bad("unsafe or unsupported file path"));
    }
    Ok(Some(path))
}

pub(super) fn parse(text: &str) -> Result<Vec<Section<'_>>> {
    if text.contains('\0') {
        return Err(bad("expected a UTF-8 text patch"));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines().peekable();
    let mut sections = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(&head) = lines.peek() {
        let mut git = None;
        let mut mode = None;
        if let Some(pair) = head.strip_prefix("diff --git ") {
            git = Some(pair);
            lines.next();
            loop {
                match lines.peek().copied() {
                    Some(s) if s.starts_with("index ") => {
                        let args: Vec<_> = s[6..].split_ascii_whitespace().collect();
                        let ids = args.first().and_then(|v| v.split_once(".."));
                        if !ids.map_or(false, |(a, b)| {
                            [a, b].iter().all(|v| {
                                !v.is_empty()
                                    && v.len() <= 64
                                    && v.bytes().all(|c| c.is_ascii_hexdigit())
                            })
                        }) || args.len() > 2
                            || args
                                .get(1)
                                .map_or(false, |m| !matches!(*m, "100644" | "100755"))
                        {
                            return Err(bad("unsupported git index or non-regular file mode"));
                        }
                        lines.next();
                    }
                    Some("new file mode 100644") if mode.is_none() => {
                        mode = Some(Action::Add);
                        lines.next();
                    }
                    Some("deleted file mode 100644" | "deleted file mode 100755")
                        if mode.is_none() =>
                    {
                        mode = Some(Action::Delete);
                        lines.next();
                    }
                    _ => break,
                }
            }
        }
        let old = path_header(lines.next().unwrap_or(""), "--- ")?;
        let new = path_header(lines.next().unwrap_or(""), "+++ ")?;
        let paired =
            old.map_or(true, |s| s.starts_with("a/")) && new.map_or(true, |s| s.starts_with("b/"));
        let old = old.map(|s| if paired { &s[2..] } else { s });
        let new = new.map(|s| if paired { &s[2..] } else { s });
        let (path, action) = match (old, new) {
            (Some(a), Some(b)) if a == b => (a, Action::Modify),
            (None, Some(b)) => (b, Action::Add),
            (Some(a), None) => (a, Action::Delete),
            _ => {
                return Err(bad(
                    "rename/copy or mismatched file headers are not supported",
                ))
            }
        };
        if !portable(path)
            || mode.map_or(false, |m| m != action)
            || git.map_or(false, |pair| {
                !paired || pair != format!("a/{0} b/{0}", path)
            })
        {
            return Err(bad("unsafe or inconsistent git/file headers"));
        }
        if !seen.insert(path.to_uppercase().to_lowercase()) {
            return Err(bad("duplicate or case-alias patch destination"));
        }
        let mut hunks = Vec::new();
        while let Some(head) = lines.peek().and_then(|s| s.strip_prefix("@@ ")) {
            let mut words = head.split(' ');
            let (old_at, mut removed) = words
                .next()
                .and_then(|s| range(s, '-'))
                .ok_or_else(|| bad("invalid old hunk range"))?;
            let (new_at, mut added) = words
                .next()
                .and_then(|s| range(s, '+'))
                .ok_or_else(|| bad("invalid new hunk range"))?;
            if words.next() != Some("@@") || (removed == 0 && added == 0) {
                return Err(bad("invalid hunk header"));
            }
            lines.next();
            let mut data = Vec::new();
            while added > 0 || removed > 0 {
                let raw = lines.next().ok_or_else(|| bad("truncated hunk"))?;
                let c = raw.as_bytes().first().copied().unwrap_or(0);
                if !matches!(c, b' ' | b'+' | b'-') {
                    return Err(bad("invalid hunk line"));
                }
                if c != b'+' {
                    removed = removed
                        .checked_sub(1)
                        .ok_or_else(|| bad("old hunk count mismatch"))?;
                }
                if c != b'-' {
                    added = added
                        .checked_sub(1)
                        .ok_or_else(|| bad("new hunk count mismatch"))?;
                }
                let newline = lines.peek() != Some(&"\\ No newline at end of file");
                if !newline {
                    lines.next();
                }
                data.push((c, &raw[1..], newline));
            }
            hunks.push(Hunk {
                old_at,
                new_at,
                lines: data,
            });
        }
        if hunks.is_empty() {
            return Err(bad("expected at least one text hunk; binary/mode/rename-only patches are not supported"));
        }
        sections.push(Section {
            path: path.into(),
            action,
            hunks,
        });
    }
    if sections.is_empty() {
        return Err(bad("empty patch"));
    }
    Ok(sections)
}

impl Section<'_> {
    /// Exact application to a private in-memory copy, not the live file. Compare text
    /// independently of the diff transport's line endings; retain original context bytes.
    pub fn stage(&self, before: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
        if (self.action == Action::Add) == before.is_some() {
            return Err(bad("patch preimage does not match file existence"));
        }
        let src = std::str::from_utf8(before.unwrap_or_default())
            .map_err(|_| bad("patch target is not UTF-8 text"))?;
        if src.contains('\0') {
            return Err(bad("binary patch target"));
        }
        let old: Vec<_> = src.split_inclusive('\n').collect();
        let newline = if old
            .iter()
            .find(|l| l.ends_with('\n'))
            .map_or(false, |l| l.ends_with("\r\n"))
        {
            "\r\n"
        } else {
            "\n"
        };
        let mut out = String::new();
        let (mut i, mut n) = (0, 0);
        for h in &self.hunks {
            if h.old_at < i || h.old_at > old.len() || n + (h.old_at - i) != h.new_at {
                return Err(bad("hunk location does not match the shadow"));
            }
            if i < h.old_at && n > 0 && !out.ends_with('\n') {
                return Err(bad("unterminated line before intervening context"));
            }
            for line in &old[i..h.old_at] {
                out.push_str(line);
            }
            n = h.new_at;
            i = h.old_at;
            for &(c, line, nl) in &h.lines {
                if c != b'-' && n > 0 && !out.ends_with('\n') {
                    return Err(bad("content after an unterminated line"));
                }
                if c != b'+' {
                    let actual = *old
                        .get(i)
                        .ok_or_else(|| bad("hunk extends past end of file"))?;
                    let body = actual
                        .strip_suffix("\r\n")
                        .or_else(|| actual.strip_suffix('\n'))
                        .unwrap_or(actual);
                    if body != line || actual.ends_with('\n') != nl {
                        return Err(bad("patch context does not match the shadow"));
                    }
                    if c == b' ' {
                        out.push_str(actual);
                    }
                    i += 1;
                } else {
                    out.push_str(line);
                    if nl {
                        out.push_str(newline);
                    }
                }
                if c != b'-' {
                    n += 1;
                }
            }
        }
        if i < old.len() && n > 0 && !out.ends_with('\n') {
            return Err(bad("unterminated line before trailing context"));
        }
        for line in &old[i..] {
            out.push_str(line);
        }
        if self.action == Action::Delete {
            if !out.is_empty() {
                return Err(bad("deletion does not cover the whole file"));
            }
            Ok(None)
        } else {
            Ok(Some(out.into_bytes()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn multi_hunk_exact_context_and_embedded_header_data() {
        let text = "--- file.txt\t2020-01-01\n+++ file.txt\t2020-01-02\n@@ -1,2 +1,2 @@\n--- before\n+++ after\n keep\n@@ -4 +4,2 @@\n-last\n\\ No newline at end of file\n+last\n+end\n\\ No newline at end of file\n";
        let s = parse(text).unwrap();
        let after = s[0]
            .stage(Some(b"-- before\r\nkeep\r\nmiddle\r\nlast"))
            .unwrap()
            .unwrap();
        assert_eq!(after, b"++ after\r\nkeep\r\nmiddle\r\nlast\r\nend");
        assert!(s[0]
            .stage(Some(b"-- before\nkeep\nmiddle\nDIFFERENT"))
            .is_err());
        let invalid =
            "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-one\n+two\n\\ No newline at end of file\n thee\n";
        assert!(parse(invalid).unwrap()[0]
            .stage(Some(b"one\nthee\n"))
            .is_err());
    }
}
