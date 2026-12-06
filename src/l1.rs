//! Level 1 deterministic reversible masking for secrets, credentials, JWTs, AWS keys,
//! private keys, JDBC/DSN passwords, internal IPs, internal domains, emails, and local paths.
//!
//! Owned by the `engine` worker.

mod python;
pub(crate) mod yaml;

use crate::config::Config;
use crate::types::{CosveilError, L1Category, LanguageKind, Result, Span};
use crate::vault::{is_cosveil_l1_placeholder, is_cosveil_l3_symbol, Vault};
use once_cell::sync::Lazy;
use regex::Regex;

/// One L1 sensitive match discovered in text content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L1Match {
    pub span: Span,
    pub category: L1Category,
    pub raw: String,
}

#[derive(Debug, Clone)]
struct CandidateMatch {
    priority: u8,
    span: Span,
    category: L1Category,
    raw: String,
}

static RE_PEM_BLOCK: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
        .expect("valid PEM block regex")
});

static RE_PEM_HEADER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("valid PEM header regex")
});

static RE_JWT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
        .expect("valid JWT regex")
});

static RE_AWS_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?-u:\b)(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?-u:\b)").expect("valid AWS key regex")
});

static RE_DSN_SCHEME: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)(?:jdbc:[a-z0-9+.-]+://|(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|sqlserver|oracle|http|https|ftp|sftp|ldap|ldaps)://)",
    )
    .expect("valid DSN scheme regex")
});

static RE_QUERY_CRED: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)[?&;](password|passwd|pwd|secret|api[-_]?key|apikey|token|access[-_]?token)=([^\s"'`&;)\]>]+)"#,
    )
    .expect("valid query credential regex")
});

static RE_KNOWN_SECRET_PREFIX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?-u:\b)(?:(?:sk|pk)_(?:live|test)_[A-Za-z0-9_]{12,}|whsec_[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})(?-u:\b)",
    )
    .expect("valid known secret prefix regex")
});

static RE_BEARER_TOKEN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:^|[^A-Za-z0-9_])Bearer[ \t]+([A-Za-z0-9._~+/=-]{16,})").expect("valid Bearer token regex")
});

static RE_KV_SECRET_DOUBLE_QUOTED: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)(?:^|[^A-Za-z0-9_])([A-Za-z0-9_.-]*(?:password|passwd|pwd|passphrase|secret|api[-_]?key|apikey|access[-_]?key|private[-_]?key|auth[-_]?token|bearer[-_]?token|refresh[-_]?token|access[-_]?token|client[-_]?secret|webhook[-_]?secret|signing[-_]?key|encryption[-_]?key))\s*(?::=|[:=])\s*"((?:\\.|[^"\\\r\n])+)""#,
    )
    .expect("valid double-quoted KV secret regex")
});

static RE_KV_SECRET_SINGLE_OR_BACKTICK: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)(?:^|[^A-Za-z0-9_])([A-Za-z0-9_.-]*(?:password|passwd|pwd|passphrase|secret|api[-_]?key|apikey|access[-_]?key|private[-_]?key|auth[-_]?token|bearer[-_]?token|refresh[-_]?token|access[-_]?token|client[-_]?secret|webhook[-_]?secret|signing[-_]?key|encryption[-_]?key))\s*(?::=|[:=])\s*(?:'((?:\\.|[^'\\\r\n])+)'|`([^`\r\n]+)`)"#,
    )
    .expect("valid single/backtick-quoted KV secret regex")
});

static JSON_STRING: Lazy<Regex> = Lazy::new(|| Regex::new(r#""(?:\\.|[^"\\\r\n])*""#).unwrap());
static CRED_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
    r"(?i)(?:password|passwd|pwd|passphrase|secret|api[-_]?key|access[-_]?key|private[-_]?key|signing[-_]?key|encryption[-_]?key|token)$"
).unwrap()
});
static JSON_NUMBER: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?").unwrap());

/// L3 must not erase the key that lets audit recognize a weak credential literal.
pub(crate) fn is_credential_name(name: &str) -> bool { CRED_KEY.is_match(name) }

pub(crate) struct CredentialField {
    pub span: Span,
    pub password: bool,
    pub numeric: bool,
}

/// Source ranges are kept separate from YAML indicators: generic detectors
/// and previously learned values must never mistake scalar syntax for a secret.
#[derive(Default)]
pub(crate) struct Fields {
    values: Vec<CredentialField>,
    syntax: Vec<Span>,
    // An inline comment between a YAML key and its following indicator is not its value.
    value_comments: Vec<usize>,
    python: python::Regions,
    namespaces: Vec<Span>,
    bad_password: Option<&'static str>,
    bad_secret: Option<&'static str>,
}

impl Fields {
    pub(crate) fn new(content: &str) -> Self {
        Self {
            values: structured_fields(content),
            ..Self::default()
        }
    }

    /// Append a typed passage, shifting its local byte offsets into the input.
    pub(crate) fn add_passage(&mut self, part: &str, kind: LanguageKind, offset: usize) {
        let values = self.values.len();
        let syntax = self.syntax.len();
        let comments = self.value_comments.len();
        if kind == LanguageKind::Python {
            python::collect(part, offset, self);
        }
        if matches!(kind, LanguageKind::Proto | LanguageKind::Java) && RE_INTERNAL_DOMAIN.is_match(part) {
            let a = crate::lang::analyzer_for(kind).analyze(part, std::path::Path::new(""), &Config::default());
            self.namespaces.extend(crate::lang::namespace_spans(part, &a).into_iter()
                .map(|s| Span::new(s.start+offset, s.end+offset)));
        }
        multiline_fields(part, kind, self);
        language_fields(part, kind, &mut self.values);
        if matches!(kind, LanguageKind::Yaml | LanguageKind::Markdown) {
            yaml::collect(part, self, kind == LanguageKind::Yaml);
        }
        for span in self.values[values..]
            .iter_mut()
            .map(|f| &mut f.span)
            .chain(self.syntax[syntax..].iter_mut())
        {
            span.start += offset;
            span.end += offset;
        }
        for pos in &mut self.value_comments[comments..] {
            *pos += offset;
        }
    }

    fn for_kind(content: &str, kind: LanguageKind) -> Self {
        let mut fields = Self::new(content);
        fields.add_passage(content, kind, 0);
        fields
    }

    fn uncertain(&mut self, password: bool, reason: &'static str) {
        let slot = if password {
            &mut self.bad_password
        } else {
            &mut self.bad_secret
        };
        slot.get_or_insert(reason);
    }

    fn check(&self, config: &Config) -> Result<()> {
        for (enabled, problem) in [
            (config.l1.mask_passwords, self.bad_password),
            (config.l1.mask_secrets, self.bad_secret),
        ] {
            if let (true, Some(reason)) = (enabled, problem) {
                return Err(CosveilError::Config(reason.into()));
            }
        }
        Ok(())
    }
}

pub(crate) fn data_fields(content: &str, kind: LanguageKind) -> Vec<CredentialField> {
    let mut values = Fields::for_kind(content, kind).values;
    values.sort_by_key(|f| f.span.start);
    values
}

/// Capture the source spelling (not the decoded password) for byte-exact reversal.
pub(crate) fn structured_fields(content: &str) -> Vec<CredentialField> {
    let mut fields = Vec::new();
    for tok in JSON_STRING.find_iter(content) {
        let rest = content[tok.end()..].trim_start();
        let value = match rest.strip_prefix(':') {
            Some(s) => s.trim_start(),
            None => continue,
        };
        let key: String = match serde_json::from_str(tok.as_str()) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if !CRED_KEY.is_match(&key) {
            continue;
        }
        let offset = content.len() - value.len();
        let (start, end, numeric) = if value.starts_with('"') {
            let len = JSON_STRING
                .find(value)
                .filter(|m| m.start() == 0)
                .map(|m| m.end() - 1)
                .unwrap_or_else(|| value.find(&['\r', '\n'][..]).unwrap_or(value.len()));
            (offset + 1, offset + len, false)
        } else if let Some(n) = JSON_NUMBER.find(value) {
            (offset, offset + n.end(), true)
        } else {
            continue;
        };
        let raw = &content[start..end];
        if !raw.is_empty() && !is_cosveil_l1_placeholder(raw) && !is_env_placeholder(raw) {
            fields.push(CredentialField {
                span: Span::new(start, end),
                password: is_password_key(&key),
                numeric,
            });
        }
    }
    for cap in RE_XML_CRED_ELEMENT.captures_iter(content) {
        if !cap[1].eq_ignore_ascii_case(&cap[3]) {
            continue;
        }
        let m = cap.get(2).unwrap();
        let mut raw = m.as_str();
        let mut start = m.start();
        if let Some(cdata) = raw
            .strip_prefix("<![CDATA[")
            .and_then(|s| s.strip_suffix("]]>"))
        {
            start += 9;
            raw = cdata;
        }
        start += raw.len() - raw.trim_start().len();
        let val = raw.trim();
        if !val.is_empty() && !is_cosveil_l1_placeholder(val) && !is_env_placeholder(val) {
            fields.push(CredentialField {
                span: Span::new(start, start + val.len()),
                password: is_password_key(&cap[1]),
                numeric: false,
            });
        }
    }
    fields.sort_by_key(|f| f.span.start);
    fields
}

/// Keep string delimiters, including the Java text block's opening newline.
/// Go interpreted strings (unlike raw strings) cannot cross a line break.
fn multiline_fields(content: &str, kind: LanguageKind, fields: &mut Fields) {
    match kind {
        LanguageKind::Java if content.contains("\"\"\"") => (),
        LanguageKind::Go if content.contains('\x60') || (content.contains(":=") && content.contains('"')) => (),
        _ => return,
    }
    static OPEN: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r#"(?i)(?:^|[^A-Za-z0-9_])([a-z_][a-z0-9_.-]*)\s*(:=|[:=])\s*("""|\x60|")"#)
            .unwrap()
    });
    const UNCLOSED: &str = "cannot safely delimit a Go credential string; check its closing quote";
    let bytes = content.as_bytes();
    let mut consumed = 0;
    for cap in OPEN.captures_iter(content) {
        let open = cap.get(3).unwrap();
        let delimiter = open.as_str();
        if open.start() < consumed || !is_credential_name(&cap[1]) {
            continue;
        }
        if kind == LanguageKind::Go && &cap[2] == ":=" && delimiter == "\"\"\"" {
            fields.uncertain(is_password_key(&cap[1]), UNCLOSED);
        }
        if (kind == LanguageKind::Java) != (delimiter == "\"\"\"")
            || (delimiter == "\"" && &cap[2] != ":=")
        {
            continue;
        }
        let start = open.end();
        let mut end = start;
        while end < bytes.len() && !bytes[end..].starts_with(delimiter.as_bytes()) {
            if delimiter == "\"" && matches!(bytes[end], b'\r' | b'\n') {
                break;
            }
            if delimiter != "\x60" && bytes[end] == b'\\' {
                if delimiter == "\"" && matches!(bytes.get(end + 1), Some(b'\r' | b'\n')) {
                    break;
                }
                end = (end + 2).min(bytes.len());
            } else {
                end += 1;
            }
        }
        let password = is_password_key(&cap[1]);
        if kind == LanguageKind::Go
            && &cap[2] == ":="
            && !bytes[end..].starts_with(delimiter.as_bytes())
        {
            fields.uncertain(password, UNCLOSED);
        }
        consumed = (end + delimiter.len()).min(bytes.len());
        let raw = &content[start..end];
        let val = if delimiter == "\"" { raw } else { raw.trim() };
        if !val.trim().is_empty() && !is_env_placeholder(val) && !is_cosveil_l1_placeholder(val) {
            let offset = if delimiter == "\"" {
                start
            } else {
                start + raw.len() - raw.trim_start().len()
            };
            fields.values.push(CredentialField {
                span: Span::new(offset, offset + val.len()),
                password,
                numeric: false,
            });
        }
    }
}

/// Properties and dotenv assignments are data, not program expressions. A short
/// dictionary password (or an unquoted value with spaces) must be covered in full.
fn language_fields(content: &str, kind: LanguageKind, fields: &mut Vec<CredentialField>) {
    if kind == LanguageKind::Properties {
        use crate::lang::properties::{visit, Entry};
        visit(content, |entry| {
            if let Entry::Field { key, value, .. } = entry {
                let raw = &content[value.start..value.end];
                if CRED_KEY.is_match(&key)
                    && !raw.is_empty()
                    && !is_cosveil_l1_placeholder(raw)
                    && !is_env_placeholder(raw)
                {
                    fields.push(CredentialField {
                        span: value,
                        password: is_password_key(&key),
                        numeric: false,
                    });
                }
            }
        });
        return;
    }
    if kind != LanguageKind::Env {
        return;
    }
    static ASSIGN: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?m)^[ \t]*([A-Za-z0-9_.-]+)[ \t]*[:=][ \t]*([^\r\n]+)").unwrap()
    });
    for cap in ASSIGN.captures_iter(content) {
        if !CRED_KEY.is_match(&cap[1]) {
            continue;
        }
        let m = cap.get(2).unwrap();
        let val = m.as_str().trim_end();
        if val.is_empty()
            || val.starts_with(&['\'', '"', '\x60'][..])
            || is_cosveil_l1_placeholder(val)
            || is_env_placeholder(val)
        {
            continue;
        }
        fields.push(CredentialField {
            span: Span::new(m.start(), m.start() + val.len()),
            password: is_password_key(&cap[1]),
            numeric: false,
        });
    }
}

static RE_JSON_KV_SECRET_SINGLE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)["']([A-Za-z0-9_.-]*(?:password|passwd|pwd|passphrase|secret|api[-_]?key|apikey|access[-_]?key|private[-_]?key|auth[-_]?token|bearer[-_]?token|refresh[-_]?token|access[-_]?token|client[-_]?secret|webhook[-_]?secret|signing[-_]?key|encryption[-_]?key|token))["']\s*:\s*'((?:\\.|[^'\\\r\n])+)'"#,
    )
    .expect("valid JSON single-quoted KV secret regex")
});

static RE_XML_CRED_ELEMENT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)<([A-Za-z0-9_.:-]*(?:password|passwd|pwd|passphrase|secret|apikey|api[-_]key|access[-_]?key|private[-_]?key|auth[-_]?token|bearer[-_]?token|refresh[-_]?token|access[-_]?token|client[-_]?secret|webhook[-_]?secret|signing[-_]?key|encryption[-_]?key|token))(?:\s[^>]*)?>\s*(<!\[CDATA\[(?s:.*?)\]\]>|[^<]+?)\s*</([A-Za-z0-9_.:-]+)>",
    )
    .expect("valid XML credential element regex")
});

static RE_KV_SECRET_UNQUOTED: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?im)^[ \t]*([A-Za-z0-9_.-]*(?:password|passwd|pwd|passphrase|secret|api[-_]?key|apikey|access[-_]?key|private[-_]?key|auth[-_]?token|bearer[-_]?token|client[-_]?secret|webhook[-_]?secret|signing[-_]?key|encryption[-_]?key))[ \t]*(?::=|[:=])[ \t]*([^\s"'`\r\n]{4,})"#,
    )
    .expect("valid unquoted KV secret regex")
});

// Unlike a configuration file, chat can introduce an assignment mid-sentence.
static CHAT_ASSIGNMENT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:^|[^A-Za-z0-9_])([a-z][a-z0-9_.-]*)[ \t]*(?::=|[:=])[ \t]*([^\s"'`;,<>()\[\]{}，。；]+)"#).unwrap()
});

static RE_EMAIL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
        .expect("valid email regex")
});

static RE_RFC1918_IP: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?:10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|172\.(?:1[6-9]|2\d|3[0-1])|192\.168)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)",
    )
    .expect("valid RFC1918 IP regex")
});

static RE_INTERNAL_DOMAIN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:internal|corp|local|lan|intranet|intra|priv)",
    )
    .expect("valid internal domain regex")
});

static RE_WIN_PATH: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"[A-Za-z]:(?:\\{1,2}|/)(?:Users|home|Documents|Desktop|Work|Projects|dev|opt|var|tmp|etc)(?:(?:\\{1,2}|/)[^\s"'`<>|;,\)\]]+)*|[A-Za-z]:\\(?:\\?[A-Za-z0-9._-]+){2,}"#,
    )
    .expect("valid Windows local path regex")
});

static RE_UNIX_HOME_PATH: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"/(?:Users|home)/[A-Za-z0-9._-]+(?:/[^\s"'`<>|;,\)\]]*)*"#)
        .expect("valid Unix home path regex")
});

static RE_QUOTED_LITERAL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"["'`]([^"'`\r\n\s]{16,})["'`]"#).expect("valid quoted literal regex")
});

/// Compute Shannon entropy (bits per character) of a string.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Exempt complete, simple references only; a default value or trailing literal may itself be a password.
pub(crate) fn is_env_placeholder(val: &str) -> bool {
    static RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
        r"^(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_.-]*\}|\$\([A-Za-z_][A-Za-z0-9_]*\)|\{\{\s*[A-Za-z_][A-Za-z0-9_.-]*\s*\}\}|#\{[A-Za-z_][A-Za-z0-9_.-]*\}|(?:env|vault|ssm|secretsmanager):[A-Za-z_][A-Za-z0-9_./-]*|arn:aws:secretsmanager:[A-Za-z0-9:/_-]+)$"
    ).unwrap()
    });
    RE.is_match(val.trim())
}

fn is_trivial_non_secret_word(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "true"
            | "false"
            | "null"
            | "nil"
            | "none"
            | "empty"
            | "default"
            | "string"
            | "bool"
            | "boolean"
            | "int"
            | "integer"
            | "error"
            | "password"
            | "passwd"
            | "secret"
            | "token"
            | "apikey"
            | "api_key"
            | "required"
            | "optional"
            | "undefined"
            | "placeholder"
    )
}

fn is_rfc2606_email(email: &str) -> bool {
    let lower = email.to_ascii_lowercase();
    let domain = match lower.rsplit_once('@') {
        Some((_, d)) => d,
        None => return false,
    };
    domain == "example.invalid"
        || domain.ends_with(".example.invalid")
        || domain == "example.com"
        || domain.ends_with(".example.com")
        || domain == "example.org"
        || domain.ends_with(".example.org")
        || domain == "example.test"
        || domain.ends_with(".example.test")
}

fn looks_like_unquoted_code_expr(val: &str) -> bool {
    if val.contains('(')
        || val.contains(')')
        || val.contains('[')
        || val.contains(']')
        || val.contains('{')
        || val.contains('}')
        || val.contains("->")
        || val.contains("=>")
        || val.ends_with(';')
        || val.ends_with(',')
    {
        return true;
    }
    // Dotted identifier reference like `req.Password` or `cfg.Secret` (no digits/symbols)
    if val.contains('.')
        && val
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b'.' || b == b'_')
    {
        return true;
    }
    // Purely alphabetic short/medium identifier without digits or symbols (e.g. `userPassword`)
    let has_digit_or_symbol = val
        .bytes()
        .any(|b| b.is_ascii_digit() || (!b.is_ascii_alphanumeric() && b != b'_'));
    if !has_digit_or_symbol && val.len() < 16 {
        return true;
    }
    false
}

fn looks_like_high_entropy_secret(val: &str, config: &Config) -> bool {
    if val.len() < config.l1.min_secret_len {
        return false;
    }
    if is_cosveil_l1_placeholder(val) || is_cosveil_l3_symbol(val) || is_env_placeholder(val) {
        return false;
    }
    if val.contains("://")
        || val.starts_with("jdbc:")
        || val.contains('/')
        || val.contains('\\')
        || val.contains('@')
        || val.contains('{')
        || val.contains('}')
        || val.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    // Skip dotted Java/Go FQCNs (`org.springframework.web.bind.annotation.RestController`)
    if val.matches('.').count() >= 2
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
    {
        return false;
    }
    // Skip pure alphabetic/underscore identifiers (`AbstractSingletonProxyFactoryBean`)
    let has_digit = val.bytes().any(|b| b.is_ascii_digit());
    let has_upper = val.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = val.bytes().any(|b| b.is_ascii_lowercase());
    let has_symbol = val
        .bytes()
        .any(|b| !b.is_ascii_alphanumeric() && b != b'_' && b != b'-' && b != b'.');

    // Require genuine mixed character entropy classes (digits or special symbols, not pure words)
    if !has_digit && !has_symbol {
        return false;
    }
    if !(has_upper || has_lower) {
        return false;
    }
    // Exclude standard UUIDs (`550e8400-e29b-41d4-a716-446655440000`) which are hex + hyphens
    if val.len() == 36
        && val.as_bytes()[8] == b'-'
        && val.as_bytes()[13] == b'-'
        && val.as_bytes()[18] == b'-'
        && val.as_bytes()[23] == b'-'
        && val.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return false;
    }

    shannon_entropy(val) >= config.l1.entropy_threshold
}

/// A long backticked chain of known calls can exceed the entropy threshold by
/// itself. This exception covers only the entropy heuristic, never credential
/// assignments, vendor formats, or previously vaulted values.
fn known_chat_call(value: &str, vault: &Vault) -> bool {
    static CALL: Lazy<Regex> = Lazy::new(|| {
        let id = "[A-Za-z_][A-Za-z0-9_]*";
        let member = format!(r"{id}(?:\((?:{id}(?:,{id})*)?\))?");
        Regex::new(&format!(r"^{member}(?:\.{member})*$")).unwrap()
    });
    value.contains('(') && CALL.is_match(value)
        && value.split(|c| matches!(c, '(' | ')' | '.' | ',')).filter(|s| !s.is_empty())
            .all(|s| vault.reserved_repo_tokens.contains(&s.to_ascii_lowercase()))
}

/// Collect passwords embedded in DSN / JDBC URLs (`scheme://user:pass@host:port/db`),
/// correctly supporting passwords that themselves contain `@` (splitting authority on the LAST `@`).
/// Also returns the byte spans of DSN authorities containing `@` so the email detector never
/// misclassifies `pass@host` as an email address.
fn collect_dsn_passwords(
    content: &str,
    out: &mut Vec<CandidateMatch>,
    emit_passwords: bool,
) -> Vec<Span> {
    let bytes = content.as_bytes();
    let mut authority_spans = Vec::new();
    for m in RE_DSN_SCHEME.find_iter(content) {
        let auth_start = m.end();
        let mut auth_end = auth_start;
        while auth_end < bytes.len() {
            let b = bytes[auth_end];
            if matches!(
                b,
                b'/' | b'?'
                    | b'#'
                    | b'"'
                    | b'\''
                    | b'`'
                    | b')'
                    | b'>'
                    | b';'
                    | b','
                    | b' '
                    | b'\t'
                    | b'\r'
                    | b'\n'
            ) {
                break;
            }
            auth_end += 1;
        }
        if auth_end <= auth_start {
            continue;
        }
        let authority = &content[auth_start..auth_end];
        // Authority format is `[userinfo@]host[:port]`. Because passwords can contain `@`
        // (e.g. `postgres://payroll_ro:S3cr3tP@ss2026@10.24.8.20:5432/db`), split on the LAST `@`.
        if let Some(at_rel) = authority.rfind('@') {
            authority_spans.push(Span::new(auth_start, auth_end));
            let userinfo = &authority[..at_rel];
            if emit_passwords {
                if let Some(colon_rel) = userinfo.find(':') {
                    let pass_start = auth_start + colon_rel + 1;
                    let pass_end = auth_start + at_rel;
                    if pass_end > pass_start {
                        let pass = &content[pass_start..pass_end];
                        if !is_cosveil_l1_placeholder(pass) && !is_env_placeholder(pass) {
                            out.push(CandidateMatch {
                                priority: 2,
                                span: Span::new(pass_start, pass_end),
                                category: L1Category::Password,
                                raw: pass.to_string(),
                            });
                        }
                    }
                }
            }
        }
    }
    authority_spans
}

fn is_password_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("pwd")
        || lower.contains("passphrase")
}

fn looks_like_url_value(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("jdbc:")
        || lower.starts_with("postgres://")
        || lower.starts_with("postgresql://")
        || lower.starts_with("mysql://")
        || lower.starts_with("mariadb://")
        || lower.starts_with("mongodb://")
        || lower.starts_with("mongodb+srv://")
        || lower.starts_with("redis://")
        || lower.starts_with("rediss://")
        || lower.starts_with("amqp://")
        || lower.starts_with("amqps://")
        || lower.starts_with("ldap://")
        || lower.starts_with("ldaps://")
}

/// Scan text content and return non-overlapping L1 sensitive spans ordered by start offset.
pub fn detect_l1_matches(content: &str, config: &Config) -> Vec<L1Match> {
    detect_for_kind(content, config, LanguageKind::PlainText)
}

/// A final full stop in prose is punctuation, not an extra IP octet or DNS label.
pub(crate) fn sentence_stop(bytes: &[u8], end: usize) -> bool {
    bytes.get(end) == Some(&b'.') && bytes.get(end + 1).map_or(true, |b|
        !b.is_ascii_alphanumeric() && !matches!(*b, b'-' | b'_' | b'.'))
}

pub(crate) fn detect_for_kind(content: &str, config: &Config, kind: LanguageKind) -> Vec<L1Match> {
    detect(content, config, None, Fields::for_kind(content, kind))
}

fn detect(
    content: &str,
    config: &Config,
    chat_vault: Option<&Vault>,
    fields: Fields,
) -> Vec<L1Match> {
    if content.is_empty() {
        return Vec::new();
    }

    let bytes = content.as_bytes();
    let mut candidates: Vec<CandidateMatch> = Vec::new();

    // Tier 0: PEM private keys
    if config.l1.mask_secrets {
        for m in RE_PEM_BLOCK.find_iter(content) {
            candidates.push(CandidateMatch {
                priority: 0,
                span: Span::new(m.start(), m.end()),
                category: L1Category::PrivateKey,
                raw: m.as_str().to_string(),
            });
        }
        for m in RE_PEM_HEADER.find_iter(content) {
            candidates.push(CandidateMatch {
                priority: 0,
                span: Span::new(m.start(), m.end()),
                category: L1Category::PrivateKey,
                raw: m.as_str().to_string(),
            });
        }
    }

    // Tier 1: JWTs & AWS keys
    if config.l1.mask_secrets {
        for m in RE_JWT.find_iter(content) {
            candidates.push(CandidateMatch {
                priority: 1,
                span: Span::new(m.start(), m.end()),
                category: L1Category::Jwt,
                raw: m.as_str().to_string(),
            });
        }
        for m in RE_AWS_KEY.find_iter(content) {
            candidates.push(CandidateMatch {
                priority: 1,
                span: Span::new(m.start(), m.end()),
                category: L1Category::AwsKey,
                raw: m.as_str().to_string(),
            });
        }
    }

    // Tier 2: DSN / JDBC passwords, URL query credentials, known vendor secret prefixes, Bearer tokens
    let dsn_authority_spans =
        collect_dsn_passwords(content, &mut candidates, config.l1.mask_passwords);

    for cap in RE_QUERY_CRED.captures_iter(content) {
        if let (Some(key_m), Some(val_m)) = (cap.get(1), cap.get(2)) {
            let val = val_m.as_str();
            if is_cosveil_l1_placeholder(val) || is_env_placeholder(val) {
                continue;
            }
            let is_pwd = is_password_key(key_m.as_str());
            if is_pwd && config.l1.mask_passwords {
                candidates.push(CandidateMatch {
                    priority: 2,
                    span: Span::new(val_m.start(), val_m.end()),
                    category: L1Category::Password,
                    raw: val.to_string(),
                });
            } else if !is_pwd && config.l1.mask_secrets {
                candidates.push(CandidateMatch {
                    priority: 2,
                    span: Span::new(val_m.start(), val_m.end()),
                    category: L1Category::Secret,
                    raw: val.to_string(),
                });
            }
        }
    }

    if config.l1.mask_secrets {
        for m in RE_KNOWN_SECRET_PREFIX.find_iter(content) {
            candidates.push(CandidateMatch {
                priority: 2,
                span: Span::new(m.start(), m.end()),
                category: L1Category::Secret,
                raw: m.as_str().to_string(),
            });
        }
        for cap in RE_BEARER_TOKEN.captures_iter(content) {
            if let Some(tok_m) = cap.get(1) {
                let tok = tok_m.as_str();
                if !is_cosveil_l1_placeholder(tok) && !is_env_placeholder(tok) {
                    candidates.push(CandidateMatch {
                        priority: 2,
                        span: Span::new(tok_m.start(), tok_m.end()),
                        category: L1Category::Secret,
                        raw: tok.to_string(),
                    });
                }
            }
        }
    }

    // Tier 3: Structured JSON/XML credential fields & key-value password/secret assignments
    // E1: Detect quoted JSON credential keys (`"password": "orchid71"`, `"password": "a\"b"`)
    // and XML credential elements (`<password>...</password>`, `<apiKey>...</apiKey>`, etc.)
    // regardless of length or entropy (excluding validated env placeholders and L1 placeholders).
    for f in fields.values {
        if (!f.numeric || chat_vault.is_some())
            && ((f.password && config.l1.mask_passwords) || (!f.password && config.l1.mask_secrets))
        {
            candidates.push(CandidateMatch {
                priority: 3,
                raw: content[f.span.start..f.span.end].to_owned(),
                span: f.span,
                category: if f.password {
                    L1Category::Password
                } else {
                    L1Category::Secret
                },
            });
        }
    }
    for re in [&*RE_JSON_KV_SECRET_SINGLE] {
        for cap in re.captures_iter(content) {
            if let (Some(key_m), Some(val_m)) = (cap.get(1), cap.get(2)) {
                let val = val_m.as_str();
                if val.trim().is_empty()
                    || is_cosveil_l1_placeholder(val)
                    || is_env_placeholder(val)
                    || looks_like_url_value(val)
                {
                    continue;
                }
                let is_pwd = is_password_key(key_m.as_str());
                if is_pwd && config.l1.mask_passwords {
                    candidates.push(CandidateMatch {
                        priority: 3,
                        span: Span::new(val_m.start(), val_m.end()),
                        category: L1Category::Password,
                        raw: val.to_string(),
                    });
                } else if !is_pwd && config.l1.mask_secrets {
                    candidates.push(CandidateMatch {
                        priority: 3,
                        span: Span::new(val_m.start(), val_m.end()),
                        category: L1Category::Secret,
                        raw: val.to_string(),
                    });
                }
            }
        }
    }

    for re in [
        &*RE_KV_SECRET_DOUBLE_QUOTED,
        &*RE_KV_SECRET_SINGLE_OR_BACKTICK,
    ] {
        for cap in re.captures_iter(content) {
            if let (Some(key_m), Some(val_m)) = (cap.get(1), cap.get(2).or_else(|| cap.get(3))) {
                let val = val_m.as_str();
                if val.trim().is_empty()
                    || is_cosveil_l1_placeholder(val)
                    || is_env_placeholder(val)
                    || looks_like_url_value(val)
                {
                    continue;
                }
                let is_pwd = is_password_key(key_m.as_str());
                if is_pwd && config.l1.mask_passwords {
                    candidates.push(CandidateMatch {
                        priority: 3,
                        span: Span::new(val_m.start(), val_m.end()),
                        category: L1Category::Password,
                        raw: val.to_string(),
                    });
                } else if !is_pwd && config.l1.mask_secrets {
                    candidates.push(CandidateMatch {
                        priority: 3,
                        span: Span::new(val_m.start(), val_m.end()),
                        category: L1Category::Secret,
                        raw: val.to_string(),
                    });
                }
            }
        }
    }

    for cap in RE_KV_SECRET_UNQUOTED.captures_iter(content) {
        if let (Some(key_m), Some(val_m)) = (cap.get(1), cap.get(2)) {
            let val = val_m.as_str();
            if is_cosveil_l1_placeholder(val)
                || is_env_placeholder(val)
                || is_trivial_non_secret_word(val)
                || looks_like_unquoted_code_expr(val)
            {
                continue;
            }
            let is_pwd = is_password_key(key_m.as_str());
            if is_pwd && config.l1.mask_passwords {
                candidates.push(CandidateMatch {
                    priority: 3,
                    span: Span::new(val_m.start(), val_m.end()),
                    category: L1Category::Password,
                    raw: val.to_string(),
                });
            } else if !is_pwd && config.l1.mask_secrets {
                candidates.push(CandidateMatch {
                    priority: 3,
                    span: Span::new(val_m.start(), val_m.end()),
                    category: L1Category::Secret,
                    raw: val.to_string(),
                });
            }
        }
    }

    // Tier 4: Emails & Local OS Paths
    if config.l1.mask_emails {
        for m in RE_EMAIL.find_iter(content) {
            let start = m.start();
            let end = m.end();
            // Never misclassify `pass@host` inside a DSN URL authority as an email address!
            let inside_dsn_auth = dsn_authority_spans
                .iter()
                .any(|sp| start < sp.end && sp.start < end);
            if inside_dsn_auth {
                continue;
            }
            let prev_ok = start == 0
                || !matches!(
                    bytes[start - 1],
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'%' | b'+' | b'-'
                );
            let next_ok = end == bytes.len()
                || !matches!(
                    bytes[end],
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-'
                );
            let raw = m.as_str();
            if prev_ok && (next_ok || sentence_stop(bytes, end)) && !is_cosveil_l1_placeholder(raw) && !is_rfc2606_email(raw) {
                candidates.push(CandidateMatch {
                    priority: 4,
                    span: Span::new(start, end),
                    category: L1Category::Email,
                    raw: raw.to_string(),
                });
            }
        }
    }

    if config.l1.mask_local_paths {
        for m in RE_WIN_PATH.find_iter(content) {
            let start = m.start();
            let mut end = m.end();
            let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            // Trim any trailing trailing backslash before a quote (`C:\Users\foo\"`)
            while end > start && bytes[end - 1] == b'\\' {
                end -= 1;
            }
            if prev_ok && end > start + 3 {
                let raw = &content[start..end];
                if !is_cosveil_l1_placeholder(raw) {
                    candidates.push(CandidateMatch {
                        priority: 4,
                        span: Span::new(start, end),
                        category: L1Category::LocalPath,
                        raw: raw.to_string(),
                    });
                }
            }
        }

        for m in RE_UNIX_HOME_PATH.find_iter(content) {
            let start = m.start();
            let end = m.end();
            let prev_ok = start == 0
                || !matches!(
                    bytes[start - 1],
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'/'
                );
            let raw = m.as_str();
            if prev_ok && !is_cosveil_l1_placeholder(raw) {
                candidates.push(CandidateMatch {
                    priority: 4,
                    span: Span::new(start, end),
                    category: L1Category::LocalPath,
                    raw: raw.to_string(),
                });
            }
        }
    }

    // Tier 5: RFC 1918 Private IPs & Internal Domains (strict boundary checks!)
    if config.l1.mask_ips {
        for m in RE_RFC1918_IP.find_iter(content) {
            let start = m.start();
            let end = m.end();
            let prev_ok =
                start == 0 || (!bytes[start - 1].is_ascii_digit() && bytes[start - 1] != b'.');
            let next_ok =
                end == bytes.len() || (!bytes[end].is_ascii_digit() && bytes[end] != b'.');
            let raw = m.as_str();
            if prev_ok && (next_ok || sentence_stop(bytes, end)) && !is_cosveil_l1_placeholder(raw) {
                candidates.push(CandidateMatch {
                    priority: 5,
                    span: Span::new(start, end),
                    category: L1Category::IpAddress,
                    raw: raw.to_string(),
                });
            }
        }
    }

    if config.l1.mask_domains {
        for m in RE_INTERNAL_DOMAIN.find_iter(content) {
            let start = m.start();
            let end = m.end();
            let prev_ok = start == 0
                || !matches!(
                    bytes[start - 1],
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-'
                );
            let next_ok = end == bytes.len()
                || !matches!(
                    bytes[end],
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-'
                );
            let raw = m.as_str();
            if prev_ok
                && (next_ok || sentence_stop(bytes, end))
                && !is_cosveil_l1_placeholder(raw)
                && !raw.to_ascii_lowercase().ends_with(".example.test")
            {
                candidates.push(CandidateMatch {
                    priority: 5,
                    span: Span::new(start, end),
                    category: L1Category::InternalDomain,
                    raw: raw.to_string(),
                });
            }
        }
    }

    // Tier 6: High-entropy secret literals
    if config.l1.mask_secrets {
        fields
            .python
            .entropy_candidates(content, config, &mut candidates);
        for cap in RE_QUOTED_LITERAL.captures_iter(content) {
            if let Some(val_m) = cap.get(1) {
                let val = val_m.as_str();
                let inline = chat_vault.map_or(false, |v| {
                    let quote = cap.get(0).unwrap().as_str();
                    quote.starts_with('`') && quote.ends_with('`') && known_chat_call(val, v)
                });
                if !inline && looks_like_high_entropy_secret(val, config) {
                    candidates.push(CandidateMatch {
                        priority: 6,
                        span: Span::new(val_m.start(), val_m.end()),
                        category: L1Category::Secret,
                        raw: val.to_string(),
                    });
                }
            }
        }
    }

    // In chat a weak password often appears without its assignment, either
    // after a prior export or repeated bare in this very prompt. Use original
    // byte spans so an enclosing credential still wins over a shorter literal.
    if chat_vault.is_some() {
        for cap in CHAT_ASSIGNMENT.captures_iter(content) {
            let key = &cap[1];
            if !is_credential_name(key) { continue; }
            let m = cap.get(2).unwrap();
            let raw = m.as_str();
            let category = if is_password_key(key) { L1Category::Password } else { L1Category::Secret };
            if (category == L1Category::Password && !config.l1.mask_passwords)
                || (category == L1Category::Secret && !config.l1.mask_secrets)
                || is_env_placeholder(raw) || is_cosveil_l1_placeholder(raw)
                || is_trivial_non_secret_word(raw) || looks_like_url_value(raw)
                || raw.starts_with('=') || raw.starts_with('>') || content[m.end()..].starts_with('(') { continue; }
            candidates.push(CandidateMatch { priority: 3, span: Span::new(m.start(), m.end()), category, raw: raw.to_owned() });
        }
    }
    let mut python = fields.python;
    python.clip(content, &mut candidates);
    let syntax = fields.syntax;
    let is_syntax = |span: Span| {
        let i = syntax.partition_point(|h| h.end <= span.start);
        syntax.get(i).map_or(false, |h| h.start <= span.start && span.end <= h.end)
    };
    // Exclude spurious assignment values before learning repeats. A real secret
    // learned elsewhere can still be masked inside a YAML comment.
    candidates.retain(|c| {
        !(c.category == L1Category::InternalDomain && fields.namespaces.iter().any(|s| s.start <= c.span.start && c.span.end <= s.end))
            && !is_syntax(c.span) && fields.value_comments.binary_search(&c.span.start).is_err()
    });
    if let Some(vault) = chat_vault {
        let mut mentions = Vec::new();
        for (spelling, category) in chat_spellings(&candidates, vault) {
            let raw: &str = spelling.as_ref();
            if raw.is_empty() { continue; }
            for (start, _) in content.match_indices(raw) {
                let end = start + raw.len();
                let span = Span::new(start, end);
                if !l1_value_boundary_ok(bytes, start, end, category) || is_syntax(span) {
                    continue;
                }
                mentions.push(CandidateMatch {
                    priority: 7, span, category, raw: raw.to_owned(),
                });
            }
        }
        candidates.extend(mentions);
    }

    // Cover every sensitive byte, including partially overlapping candidates. Merely
    // discarding the shorter interval can expose one end; adjacent intervals stay separate.
    candidates.sort_by(|a, b| {
        a.span
            .start
            .cmp(&b.span.start)
            .then_with(|| b.span.end.cmp(&a.span.end))
            .then_with(|| a.priority.cmp(&b.priority))
    });
    let mut accepted: Vec<L1Match> = Vec::new();
    for cand in candidates {
        if let Some(last) = accepted.last_mut() {
            if cand.span.start < last.span.end {
                if cand.span.end > last.span.end {
                    last.span.end = cand.span.end;
                    last.raw = content[last.span.start..last.span.end].to_owned();
                }
                continue;
            }
        }
        accepted.push(L1Match {
            span: cand.span,
            category: cand.category,
            raw: cand.raw,
        });
    }
    accepted
}

/// Decode only for lookup. Each occurrence still maps its exact source bytes:
/// a JSON spelling and the corresponding prose get distinct reversible tokens.
fn chat_spellings<'a>(
    candidates: &'a [CandidateMatch],
    vault: &'a Vault,
) -> std::collections::BTreeMap<std::borrow::Cow<'a, str>, L1Category> {
    use std::{borrow::Cow, collections::BTreeMap};
    let mut known = BTreeMap::new();
    for (raw, category) in candidates
        .iter()
        .map(|c| (c.raw.as_str(), c.category))
        .chain(vault.l1_tokens.forward.iter().map(|(raw, fake)| {
            (
                raw.as_str(),
                vault
                    .l1_categories
                    .get(fake)
                    .copied()
                    .unwrap_or(L1Category::Secret),
            )
        }))
    {
        known.insert(Cow::Borrowed(raw), category);
        if matches!(category, L1Category::Password | L1Category::Secret) && raw.contains('\\') {
            crate::lang::literals::visit_spellings(raw, |spelling| {
                if !spelling.is_empty() && spelling != raw {
                    known
                        .entry(Cow::Owned(spelling.to_owned()))
                        .or_insert(category);
                }
            });
        }
    }
    known
}

/// Inspect an unmatched slice of original source text for literal occurrences of any
/// already-active L1 placeholder in `vault.l1_tokens` (E5 fail-closed collision guard).
fn check_unmatched_l1_collisions(slice: &str, vault: &Vault) -> Result<()> {
    let collisions = vault.find_colliding_l1_placeholders(slice);
    if let Some((placeholder, original)) = collisions.into_iter().next() {
        return Err(CosveilError::VaultCollision {
            namespace: "l1_tokens".to_string(),
            original,
            fake: placeholder,
            reason: "unmatched literal in source file collides with an active L1 placeholder already issued by the vault".to_string(),
        });
    }
    Ok(())
}

/// Deterministically mask all L1 sensitive tokens in `content`, recording bijective mappings
/// in `vault` and using single-pass exact-span replacement (immune to prefix overlap bugs).
///
/// Enforces E5 fail-closed collision safety: if any unmatched slice literally contains an
/// already-active placeholder in `vault.l1_tokens`, returns `Err(CosveilError::VaultCollision)`.
pub fn mask_l1(content: &str, vault: &mut Vault, config: &Config) -> Result<String> {
    mask_for_kind(content, vault, config, LanguageKind::PlainText)
}

pub(crate) fn mask_for_kind(
    content: &str,
    vault: &mut Vault,
    config: &Config,
    kind: LanguageKind,
) -> Result<String> {
    let fields = Fields::for_kind(content, kind);
    fields.check(config)?;
    let matches = detect(content, config, None, fields);
    mask_matches(content, vault, matches)
}

pub(crate) fn mask_chat(
    content: &str,
    vault: &mut Vault,
    config: &Config,
    fields: Fields,
) -> Result<String> {
    fields.check(config)?;
    let matches = detect(content, config, Some(vault), fields);
    mask_matches(content, vault, matches)
}

fn mask_matches(content: &str, vault: &mut Vault, matches: Vec<L1Match>) -> Result<String> {

    // Collect unmatched slices first so we:
    // 1. Fail closed if any unmatched literal collides with an already-active vault placeholder.
    // 2. Register L1-shaped literals in unmatched slices as reserved BEFORE allocating any new
    //    placeholders for this file.
    let mut unmatched_ranges: Vec<Span> = Vec::new();
    let mut scan_cursor = 0usize;
    for m in &matches {
        if m.span.start > scan_cursor {
            unmatched_ranges.push(Span::new(scan_cursor, m.span.start));
        }
        if m.span.end > scan_cursor {
            scan_cursor = m.span.end;
        }
    }
    if scan_cursor < content.len() {
        unmatched_ranges.push(Span::new(scan_cursor, content.len()));
    }

    for sp in &unmatched_ranges {
        let slice = &content[sp.start..sp.end];
        check_unmatched_l1_collisions(slice, vault)?;
        vault.register_repo_text_l1_guards(slice);
    }

    if matches.is_empty() {
        return Ok(content.to_string());
    }

    let mut out = String::with_capacity(content.len());
    let mut cursor = 0usize;

    for m in matches {
        if m.span.start < cursor {
            continue;
        }
        out.push_str(&content[cursor..m.span.start]);
        let placeholder = vault.get_or_create_l1(m.category, &m.raw)?;
        out.push_str(&placeholder);
        cursor = m.span.end;
    }

    out.push_str(&content[cursor..]);
    Ok(out)
}

/// Check boundary validity for an L1 placeholder match during reverse unmasking so shorter
/// placeholders (e.g. `198.51.100.1`) NEVER match inside longer ones (`198.51.100.12`).
fn l1_placeholder_boundary_ok(bytes: &[u8], start: usize, end: usize, fake: &str) -> bool {
    let category = if fake.starts_with("COSVEIL_") { L1Category::Secret }
        else if fake.ends_with("@example.invalid") { L1Category::Email }
        else if fake.ends_with(".example.test") { L1Category::InternalDomain }
        else if fake.starts_with("/workspace/masked_path_") { L1Category::LocalPath }
        else if fake.starts_with("198.51.100.") || fake.starts_with("203.0.113.") || fake.starts_with("192.0.2.") { L1Category::IpAddress }
        else { return true; }; // Legacy/custom placeholder spelling.
    l1_value_boundary_ok(bytes, start, end, category)
}

fn l1_value_boundary_ok(bytes: &[u8], start: usize, end: usize, category: L1Category) -> bool {
    if !matches!(category, L1Category::IpAddress | L1Category::InternalDomain | L1Category::Email | L1Category::LocalPath) {
        let prev_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let next_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        return prev_ok && next_ok;
    }
    if category == L1Category::IpAddress {
        let prev_ok =
            start == 0 || (!bytes[start - 1].is_ascii_digit() && bytes[start - 1] != b'.');
        let next_ok = end == bytes.len() || (!bytes[end].is_ascii_digit() && bytes[end] != b'.') || sentence_stop(bytes, end);
        return prev_ok && next_ok;
    }
    if category == L1Category::InternalDomain {
        let prev_ok = start == 0
            || !matches!(
                bytes[start - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-'
            );
        let next_ok = end == bytes.len()
            || !matches!(
                bytes[end],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-'
            );
        return prev_ok && (next_ok || sentence_stop(bytes, end));
    }
    if category == L1Category::Email {
        let prev_ok = start == 0
            || !matches!(
                bytes[start - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'%' | b'+' | b'-'
            );
        let next_ok = end == bytes.len()
            || !matches!(
                bytes[end],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-'
            );
        return prev_ok && (next_ok || sentence_stop(bytes, end));
    }
    if category == L1Category::LocalPath {
        let prev_ok = start == 0
            || !matches!(
                bytes[start - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'/'
            );
        let next_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        return prev_ok && next_ok;
    }
    true
}

/// Locate all non-overlapping L1 placeholder spans in `content` using longest-match ordering
/// from `vault.l1_tokens`, returning `(Span, original_value)` sorted by `span.start`.
pub(crate) fn find_l1_placeholder_spans(content: &str, vault: &Vault) -> Vec<(Span, String)> {
    if content.is_empty() || vault.l1_tokens.is_empty() {
        return Vec::new();
    }

    let bytes = content.as_bytes();
    let pairs = vault.l1_tokens.longest_reverse_pairs();
    let mut found: Vec<(Span, String)> = Vec::new();

    for (fake, original) in pairs {
        if fake.is_empty() {
            continue;
        }
        let mut search_from = 0usize;
        while search_from < content.len() {
            match content[search_from..].find(fake) {
                None => break,
                Some(rel_idx) => {
                    let start = search_from + rel_idx;
                    let end = start + fake.len();
                    let overlaps = found.iter().any(|(sp, _)| start < sp.end && sp.start < end);
                    if !overlaps && l1_placeholder_boundary_ok(bytes, start, end, fake) {
                        found.push((Span::new(start, end), original.to_string()));
                        search_from = end;
                    } else {
                        search_from = start + 1;
                        while search_from < content.len() && !content.is_char_boundary(search_from)
                        {
                            search_from += 1;
                        }
                    }
                }
            }
        }
    }

    found.sort_by_key(|(sp, _)| sp.start);
    found
}

/// Reverse-map all L1 placeholders in `content` back to their original sensitive values using
/// longest-match ordering and boundary checks from `vault` in a single non-interfering pass.
pub fn unmask_l1(content: &str, vault: &Vault) -> String {
    let spans = find_l1_placeholder_spans(content, vault);
    if spans.is_empty() {
        return content.to_string();
    }

    let mut out = String::with_capacity(content.len());
    let mut cursor = 0usize;
    for (sp, orig) in spans {
        if sp.start < cursor {
            continue;
        }
        out.push_str(&content[cursor..sp.start]);
        out.push_str(&orig);
        cursor = sp.end;
    }
    out.push_str(&content[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_calculation_works() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaaaaaaaa"), 0.0);
        assert!(shannon_entropy("k9X#mP2vQ8nL4wR7tY1zB5cF0jH3dG6sA9uE2iO8") > 4.2);
    }

    #[test]
    fn masks_and_unmasks_all_l1_categories_roundtrip() {
        let cfg = Config::default();
        let mut vault = Vault::new_deterministic("l1-test-seed");

        let input = r#"
url: jdbc:postgresql://10.24.8.15:5432/acme_payroll_prod?sslmode=require
username: payroll_svc_rw
password: Pr0d#AcMe!P@y9941
database_dsn: "postgres://payroll_ro:S3cr3tP@ss2026@10.24.8.20:5432/payroll_db?sslmode=disable"
jdbc_inline: "jdbc:postgresql://10.0.1.5:5432/prod?user=admin&password=Secret123!"
api_key: "sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"
webhook_secret: "whsec_7xK9mP2qR5vW8yZ1aB4cD6eF0gH3jL5n"
high_ent: "k9X#mP2vQ8nL4wR7tY1zB5cF0jH3dG6sA9uE2iO8"
aws: "AKIAIOSFODNN7EXAMPLE"
auth: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
email: "zhang.wei@acme-corp.com"
domain: "https://erp-api.acme-corp.internal/v2/payroll"
win_path: "C:\Users\jdoe\work\secret"
unix_path: "/Users/jdoe/work/secret"
pem: |
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg
-----END RSA PRIVATE KEY-----
"#;

        let masked = mask_l1(input, &mut vault, &cfg).unwrap();

        // Zero raw secrets / infra leaked
        assert!(!masked.contains("10.24.8.15"));
        assert!(!masked.contains("10.24.8.20"));
        assert!(!masked.contains("10.0.1.5"));
        assert!(!masked.contains("Pr0d#AcMe!P@y9941"));
        assert!(!masked.contains("S3cr3tP@ss2026"));
        assert!(!masked.contains("Secret123!"));
        assert!(!masked.contains("sk_live_acme_"));
        assert!(!masked.contains("whsec_7xK9mP"));
        assert!(!masked.contains("k9X#mP2vQ8nL4wR7"));
        assert!(!masked.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!masked.contains("eyJhbGciOi"));
        assert!(!masked.contains("zhang.wei@acme-corp.com"));
        assert!(!masked.contains("erp-api.acme-corp.internal"));
        assert!(!masked.contains(r"C:\Users\jdoe\work\secret"));
        assert!(!masked.contains("/Users/jdoe/work/secret"));
        assert!(!masked.contains("BEGIN RSA PRIVATE KEY"));

        // Preserves URL structure & non-secret tokens
        assert!(masked.contains("jdbc:postgresql://"));
        assert!(masked.contains(":5432/acme_payroll_prod?sslmode=require"));
        assert!(masked.contains("postgres://payroll_ro:COSVEIL_PASS_"));
        assert!(masked.contains("Bearer COSVEIL_JWT_"));

        // Exact 100% byte-for-byte unmask roundtrip!
        let restored = unmask_l1(&masked, &vault);
        assert_eq!(restored, input);
    }

    #[test]
    fn partial_prefix_ip_and_domain_overlap_safety() {
        let cfg = Config::default();
        let mut vault = Vault::new_deterministic("overlap-seed");

        let input =
            "primary=10.24.8.15 secondary=10.24.8.150 host1=acme.internal host2=api.acme.internal";
        let masked = mask_l1(input, &mut vault, &cfg).unwrap();

        assert!(!masked.contains("10.24.8.15"));
        assert!(!masked.contains("acme.internal"));

        // Two distinct IPs and two distinct domains must map to distinct placeholders
        let p1 = vault.l1_tokens.get_forward("10.24.8.15").unwrap();
        let p2 = vault.l1_tokens.get_forward("10.24.8.150").unwrap();
        assert_ne!(p1, p2);
        let d1 = vault.l1_tokens.get_forward("acme.internal").unwrap();
        let d2 = vault.l1_tokens.get_forward("api.acme.internal").unwrap();
        assert_ne!(d1, d2);

        // Exact unmask roundtrip (no `<IP>0` corruption!)
        assert_eq!(unmask_l1(&masked, &vault), input);
    }

    #[test]
    fn does_not_false_positive_on_code_or_placeholders() {
        let cfg = Config::default();
        let input = r#"
String password = req.getPassword();
String masked = "COSVEIL_SECRET_000001";
String mail = "user000001@example.invalid";
String docIp = "198.51.100.12";
String dom = "svc-000001.example.test";
String fqcn = "org.springframework.web.bind.annotation.RestController";
"#;
        let matches = detect_l1_matches(input, &cfg);
        assert!(matches.is_empty(), "unexpected L1 matches: {:?}", matches);
    }

    #[test]
    fn e1_masks_json_quoted_and_xml_credentials_preserving_escapes() {
        let cfg = Config::default();
        let mut vault = Vault::new_deterministic("e1-seed");

        let json_in = r#"{"password":"orchid71","apiKey":"a\"b","clientSecret":"${ENV_SEC}","token":"short"}"#;
        let json_masked = mask_l1(json_in, &mut vault, &cfg).unwrap();
        assert!(
            !json_masked.contains("orchid71"),
            "leaked json password: {}",
            json_masked
        );
        assert!(
            !json_masked.contains(r#"a\"b"#),
            "leaked escaped json apiKey: {}",
            json_masked
        );
        assert!(
            !json_masked.contains("short"),
            "leaked json token: {}",
            json_masked
        );
        assert!(
            json_masked.contains(r#""password":"COSVEIL_PASS_"#),
            "{}",
            json_masked
        );
        assert!(
            json_masked.contains(r#""clientSecret":"${ENV_SEC}""#),
            "{}",
            json_masked
        );
        assert_eq!(unmask_l1(&json_masked, &vault), json_in);

        let xml_in = "<config><password>orchid71</password><clientSecret env=\"prod\">s3&amp;cr3t</clientSecret><apiKey>${MY_KEY}</apiKey></config>";
        let xml_masked = mask_l1(xml_in, &mut vault, &cfg).unwrap();
        assert!(
            !xml_masked.contains("orchid71"),
            "leaked xml password: {}",
            xml_masked
        );
        assert!(
            !xml_masked.contains("s3&amp;cr3t"),
            "leaked xml secret: {}",
            xml_masked
        );
        assert!(
            xml_masked.contains("<password>COSVEIL_PASS_"),
            "{}",
            xml_masked
        );
        assert!(
            xml_masked.contains("<apiKey>${MY_KEY}</apiKey>"),
            "{}",
            xml_masked
        );
        assert_eq!(unmask_l1(&xml_masked, &vault), xml_in);
    }

    #[test]
    fn e2_overlap_resolution_preserves_full_enclosing_password_and_separate_dsn_parts() {
        let cfg = Config::default();
        let mut vault = Vault::new_deterministic("e2-seed");

        let input = r#"password="AKIA1234567890ABCDEF-orchid71" dsn="postgres://u:p@ss@db.corp.internal:5432/app""#;
        let masked = mask_l1(input, &mut vault, &cfg).unwrap();
        assert!(!masked.contains("AKIA1234567890ABCDEF"), "{}", masked);
        assert!(
            !masked.contains("orchid71"),
            "tail of enclosing password leaked: {}",
            masked
        );
        assert!(!masked.contains("p@ss"), "dsn password leaked: {}", masked);
        assert!(
            !masked.contains("db.corp.internal"),
            "dsn host leaked: {}",
            masked
        );
        assert!(masked.contains("password=\"COSVEIL_PASS_"), "{}", masked);
        assert_eq!(unmask_l1(&masked, &vault), input);
    }

    #[test]
    fn e5_rejects_incremental_literal_active_l1_placeholder_collision() {
        let cfg = Config::default();
        let mut vault = Vault::new_deterministic("e5-seed");

        // Initial export masks `10.0.0.1` -> assigned TEST-NET IP `F`
        let first = mask_l1("host=10.0.0.1", &mut vault, &cfg).unwrap();
        let assigned_f = vault.l1_tokens.get_forward("10.0.0.1").unwrap().to_string();
        assert!(first.contains(&assigned_f));

        // Incremental export where source now contains literal documentation IP `F` MUST fail closed!
        let colliding_src = format!("example={}", assigned_f);
        let err = mask_l1(&colliding_src, &mut vault, &cfg).unwrap_err();
        match err {
            CosveilError::VaultCollision {
                namespace,
                fake,
                original,
                ..
            } => {
                assert_eq!(namespace, "l1_tokens");
                assert_eq!(fake, assigned_f);
                assert_eq!(original, "10.0.0.1");
            }
            other => panic!("expected VaultCollision, got {:?}", other),
        }
    }
}
