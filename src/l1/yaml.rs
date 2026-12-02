//! Source spans for YAML credential block scalars. Never reserialize YAML:
//! the indicator, indentation, chomping, blank lines and CRLFs are syntax.
use super::{
    is_cosveil_l1_placeholder, is_credential_name, is_env_placeholder, is_password_key,
    CredentialField, Fields, Span,
};
use crate::lang::config_text::{find_yaml_comment_start, find_yaml_key_colon};

const AMBIGUOUS: &str =
    "cannot safely delimit a YAML credential block; check the indicator and indentation";

struct Key {
    indent: usize,
    password: bool,
    valid: bool,
}

struct Header {
    syntax: Span,
    parent_indent: usize,
    body_indent: Option<usize>,
    password: bool,
    valid: bool,
}

fn key_and_value(line: &str) -> Option<(Key, &str)> {
    let text = line.strip_prefix('\u{feff}').unwrap_or(line);
    let trim = |c| c == ' ' || c == '\t';
    let mut key_line = text.trim_start_matches(trim);
    // In a compact sequence mapping ("- password: |2"), indentation is
    // relative to the key's column, not to the dash.
    while key_line.starts_with("- ") || key_line.starts_with("-\t") {
        key_line = key_line[1..].trim_start_matches(trim);
    }
    let parent_indent = text.len() - key_line.len();
    let separated = find_yaml_key_colon(key_line);
    // A joined "password:|" is not a valid scalar declaration. Recognize it
    // anyway so a pasted malformed header fails closed rather than leaking its body.
    let colon = separated.or_else(|| key_line.find(':'))?;
    let key = key_line[..colon].trim_end();
    if key.contains('#') && find_yaml_comment_start(key).is_some() {
        return None;
    }
    let decoded;
    let key = if key.starts_with('"') {
        decoded = serde_json::from_str::<String>(key).ok()?;
        &decoded
    } else {
        key.trim_matches('\'')
    };
    if !is_credential_name(key) {
        return None;
    }

    Some((
        Key {
            indent: parent_indent,
            password: is_password_key(key),
            valid: separated.is_some() && !text[..parent_indent].contains('\t'),
        },
        key_line[colon + 1..].trim_start_matches(trim),
    ))
}

fn indicator(line: &str, mut tail: &str, key: Key) -> Option<Header> {
    let trim = |c| c == ' ' || c == '\t';
    let value_start = line.len() - tail.len();
    // Node properties such as "&saved !!str" precede the indicator.
    while tail.starts_with(&['&', '!'][..]) {
        tail = tail[tail.find(trim)?..].trim_start_matches(trim);
    }
    if !tail.starts_with(&['|', '>'][..]) {
        return None;
    }
    let end = tail.find(trim).unwrap_or(tail.len());
    let rest = tail[end..].trim_start_matches(trim);
    let mut valid = key.valid && (rest.is_empty() || rest.starts_with('#'));
    let mut indent = None;
    let mut chomp = None;
    for modifier in tail.as_bytes()[1..end].iter().copied() {
        match modifier {
            b'1'..=b'9' if indent.is_none() => {
                indent = Some(key.indent + usize::from(modifier - b'0'))
            }
            b'+' | b'-' if chomp.is_none() => chomp = Some(modifier),
            _ => valid = false,
        }
    }
    Some(Header {
        syntax: Span::new(value_start, line.len() - tail.len() + end),
        parent_indent: key.indent,
        body_indent: indent,
        password: key.password,
        valid,
    })
}

pub(crate) fn is_indicator(line: &str, span: Span) -> bool {
    if !line.contains(&['|', '>'][..]) {
        return false;
    }
    key_and_value(line)
        .and_then(|(key, value)| indicator(line, value, key))
        .map_or(false, |h| {
            h.valid && h.syntax.start <= span.start && span.end <= h.syntax.end
        })
}

pub(super) fn collect(text: &str, fields: &mut Fields, typed_yaml: bool) {
    if !text.contains(&['|', '>'][..]) {
        return;
    }
    let mut active: Option<Header> = None;
    let mut pending: Option<(Key, Option<usize>)> = None;
    let mut saw_body = false;
    let mut offset = 0;
    for physical in text.split_inclusive(&['\n', '\r'][..]) {
        let start = offset;
        offset += physical.len();
        let line = physical.trim_end_matches(&['\n', '\r'][..]);
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let body = line[indent..].trim_end_matches(&[' ', '\t'][..]);
        if body.is_empty() {
            continue;
        }
        if let Some(h) = &mut active {
            if indent >= h.body_indent.unwrap_or(h.parent_indent + 1) {
                h.body_indent.get_or_insert(indent);
                saw_body = true;
                // A '#' at body indentation is scalar data, not a comment.
                if !is_env_placeholder(body) && !is_cosveil_l1_placeholder(body) {
                    fields.values.push(CredentialField {
                        span: Span::new(start + indent, start + indent + body.len()),
                        password: h.password,
                        numeric: false,
                    });
                }
                continue;
            }
            // A sibling mapping/sequence or comment can follow an empty scalar.
            // An underindented apparent value has no safe boundary: don't guess.
            if body.starts_with('#') {
                continue;
            }
            let sibling = body == "-"
                || body.starts_with("- ")
                || body == "---"
                || body == "..."
                || body.starts_with("? ")
                || find_yaml_key_colon(body).is_some();
            if body.starts_with('\t')
                || indent > h.parent_indent
                || (!sibling && (typed_yaml || !saw_body))
            {
                fields.uncertain(h.password, AMBIGUOUS);
            }
            active = None;
        }
        // The indicator can also be on the next non-comment line. Its explicit
        // indentation is still relative to the key, not to the indicator.
        if body.starts_with('#') {
            continue;
        }
        let continuation = pending.take().and_then(|(mut key, comment)| {
            key.valid &= indent > key.indent;
            let h = indicator(line, body, key)?;
            if let Some(pos) = comment {
                fields.value_comments.push(pos);
            }
            Some(h)
        });
        let found = continuation.or_else(|| {
            let (key, value) = key_and_value(line)?;
            if value.is_empty() || value.starts_with('#') {
                let comment = if value.is_empty() {
                    None
                } else {
                    Some(start + line.len() - value.len())
                };
                pending = Some((key, comment));
                None
            } else {
                indicator(line, value, key)
            }
        });
        if let Some(mut h) = found {
            if !h.valid {
                fields.uncertain(h.password, AMBIGUOUS);
            }
            h.syntax.start += start;
            h.syntax.end += start;
            fields.syntax.push(h.syntax);
            active = Some(h);
            saw_body = false;
        }
    }
}
