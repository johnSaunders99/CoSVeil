//! Lex Java properties into logical fields while retaining byte spans in the physical source.
//! Only the key is decoded for classification. Replacements use the original value spelling.
use crate::types::Span;

pub(crate) enum Entry {
    Comment(Span),
    Field {
        key: String,
        key_span: Span,
        value: Span,
    },
}

fn space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | 0x0c)
}

fn decode_key(s: &str) -> String {
    let mut units = Vec::new();
    let mut chars = s.chars();
    while let Some(mut c) = chars.next() {
        if c == '\\' {
            c = match chars.next() {
                Some('u') => {
                    let n = (0..4).try_fold(0u16, |n, _| {
                        chars.next()?.to_digit(16).map(|d| n * 16 + d as u16)
                    });
                    if let Some(n) = n {
                        units.push(n);
                        continue;
                    } else {
                        '\u{fffd}'
                    }
                }
                Some('n') => '\n',
                Some('t') => '\t',
                Some('f') => '\x0c',
                Some('r') => '\r',
                Some(other) => other,
                None => break,
            };
        }
        units.extend_from_slice(c.encode_utf16(&mut [0; 2]));
    }
    String::from_utf16_lossy(&units)
}

pub(crate) fn visit(source: &str, mut emit: impl FnMut(Entry)) {
    let b = source.as_bytes();
    let mut at = 0;
    let mut logical = Vec::new();
    let mut offsets = Vec::new();
    while at < b.len() {
        logical.clear();
        offsets.clear();
        let mut continued = false;
        loop {
            while at < b.len() && space(b[at]) {
                at += 1;
            }
            let start = at;
            while at < b.len() && !matches!(b[at], b'\r' | b'\n') {
                at += 1;
            }
            let end = at;
            if b.get(at) == Some(&b'\r') {
                at += 1;
            }
            if b.get(at) == Some(&b'\n') {
                at += 1;
            }
            if !continued && start < end && matches!(b[start], b'#' | b'!') {
                emit(Entry::Comment(Span::new(start, end)));
                break;
            }
            logical.extend_from_slice(&b[start..end]);
            offsets.extend(start..end);
            if at < b.len()
                && b[start..end]
                    .iter()
                    .rev()
                    .take_while(|&&v| v == b'\\')
                    .count()
                    % 2
                    == 1
            {
                logical.pop();
                offsets.pop();
                continued = true;
                continue;
            }
            if logical.is_empty() {
                break;
            }
            let mut k = 0;
            while k < logical.len() && !space(logical[k]) && !matches!(logical[k], b':' | b'=') {
                if logical[k] == b'\\' && k + 1 < logical.len() {
                    k += 1;
                }
                k += 1;
            }
            let mut v = k;
            while v < logical.len() && space(logical[v]) {
                v += 1;
            }
            if matches!(logical.get(v), Some(b'=') | Some(b':')) {
                v += 1;
            }
            while v < logical.len() && space(logical[v]) {
                v += 1;
            }
            offsets.push(end);
            // All separators and escapes above are ASCII; the slices preserve UTF-8 boundaries.
            let key = decode_key(std::str::from_utf8(&logical[..k]).unwrap());
            emit(Entry::Field {
                key,
                key_span: Span::new(offsets[0], offsets[k]),
                value: Span::new(offsets[v], end),
            });
            break;
        }
    }
}
