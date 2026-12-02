//! Literal spellings that must stay private in derived output (not restore mappings).

pub(crate) fn visit_spellings(raw: &str, mut emit: impl FnMut(&str)) {
    emit(raw);
    if raw.contains('\\') {
        if let Ok(decoded) = serde_json::from_str::<String>(&format!("\"{}\"", raw)) {
            emit(&decoded);
        }
        // Java translates Unicode escapes before it interprets string escapes.
        let mut units = Vec::new();
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\' && chars.peek() == Some(&'u') {
                let mut probe = chars.clone();
                while probe.peek() == Some(&'u') {
                    probe.next();
                }
                let digits: String = probe.by_ref().take(4).collect();
                if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                    if let Ok(n) = u16::from_str_radix(&digits, 16) {
                        units.push(n);
                        chars = probe;
                        continue;
                    }
                }
            }
            units.extend_from_slice(c.encode_utf16(&mut [0; 2]));
        }
        let unicode = String::from_utf16_lossy(&units);
        emit(&unicode);
        let mut result = String::new();
        let mut it = unicode.chars().peekable();
        while let Some(c) = it.next() {
            if c != '\\' {
                result.push(c);
                continue;
            }
            match it.next() {
                Some(o @ '0'..='7') => {
                    let mut n = o.to_digit(8).unwrap();
                    for _ in 0..if n <= 3 { 2 } else { 1 } {
                        match it.peek().and_then(|c| c.to_digit(8)) {
                            Some(d) => {
                                it.next();
                                n = n * 8 + d;
                            }
                            None => break,
                        }
                    }
                    result.push(char::from_u32(n).unwrap());
                }
                Some('r') => result.push('\r'),
                Some('n') => result.push('\n'),
                Some('t') => result.push('\t'),
                Some('b') => result.push('\x08'),
                Some('f') => result.push('\x0c'),
                Some('s') => result.push(' '),
                Some('\n') => (),
                Some('\r') => {
                    if it.peek() == Some(&'\n') {
                        it.next();
                    }
                }
                Some(c) => result.push(c),
                None => result.push('\\'),
            }
        }
        emit(&result);
    }
}
