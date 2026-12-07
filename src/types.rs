//! Shared core domain types, error definitions, and path/hash utilities for CoSVeil.
//!
//! NOTE: This crate targets MSRV `rustc 1.64.0` (Edition 2021). Avoid syntax or std APIs
//! stabilized after 1.64 (e.g., `let ... else`, `OnceLock`, `Option::is_some_and`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use thiserror::Error;

/// Unified result alias for CoSVeil operations.
pub type Result<T> = std::result::Result<T, CosveilError>;

/// Top-level error type for all CoSVeil operations.
#[derive(Debug, Error)]
pub enum CosveilError {
    #[error("I/O error{}: {source}", path.as_ref().map(|p| format!(" at '{}'", p.display())).unwrap_or_default())]
    Io {
        path: Option<PathBuf>,
        #[source]
        source: std::io::Error,
    },

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Vault collision in namespace '{namespace}': destination '{fake}' ({reason})")]
    VaultCollision {
        namespace: String,
        original: String,
        fake: String,
        reason: String,
    },

    #[error("Vault error: {0}")]
    Vault(String),

    #[error("Repository is not initialized for CoSVeil (missing .cosveil/ in '{}'). Run `cosveil init` first.", .0.display())]
    NotInitialized(PathBuf),

    #[error("Git operation failed: {0}")]
    Git(String),

    #[error("Restore conflict detected in {} file(s); aborting without modifying original repo", .0.len())]
    Conflict(Vec<ConflictItem>),

    #[error("Parse error in '{}': {message}", path.display())]
    Parse { path: PathBuf, message: String },

    #[error("{0}")]
    Other(String),
}

impl CosveilError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        CosveilError::Io {
            path: Some(path.into()),
            source,
        }
    }
}

impl From<std::io::Error> for CosveilError {
    fn from(source: std::io::Error) -> Self {
        CosveilError::Io { path: None, source }
    }
}

/// Anonymization level controlling how deeply a repository is veiled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnonymizationLevel {
    /// Level 1: deterministic reversible secrets, IPs, domains, emails, local paths, credentials.
    L1,
    /// Level 2 (default): L1 + stem-level isomorphic identifier, package, and filename mapping.
    L2,
    /// Level 3: L2 + cross-file definition and local-symbol obfuscation and comment stripping.
    L3,
}

impl Default for AnonymizationLevel {
    fn default() -> Self {
        AnonymizationLevel::L2
    }
}

impl fmt::Display for AnonymizationLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnonymizationLevel::L1 => write!(f, "l1"),
            AnonymizationLevel::L2 => write!(f, "l2"),
            AnonymizationLevel::L3 => write!(f, "l3"),
        }
    }
}

impl FromStr for AnonymizationLevel {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "l1" | "1" => Ok(AnonymizationLevel::L1),
            "l2" | "2" => Ok(AnonymizationLevel::L2),
            "l3" | "3" => Ok(AnonymizationLevel::L3),
            other => Err(format!(
                "invalid anonymization level '{}' (expected l1, l2, or l3)",
                other
            )),
        }
    }
}

/// Configured comment handling policy in `.cosveil/config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommentPolicy {
    /// Level-driven default: L1 -> Keep, L2 -> RedactNonAscii, L3 -> Strip.
    Auto,
    /// Keep all comments (L1 secret masking still applies).
    Keep,
    /// Replace comments containing non-ASCII / CJK text with safe ASCII placeholders.
    RedactNonAscii,
    /// Strip or redact all comments in source files.
    Strip,
}

impl Default for CommentPolicy {
    fn default() -> Self {
        CommentPolicy::Auto
    }
}

/// Resolved concrete comment policy applied during an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveCommentPolicy {
    Keep,
    RedactNonAscii,
    Strip,
}

impl CommentPolicy {
    pub fn resolve(self, level: AnonymizationLevel) -> EffectiveCommentPolicy {
        match self {
            CommentPolicy::Auto => match level {
                AnonymizationLevel::L1 => EffectiveCommentPolicy::Keep,
                AnonymizationLevel::L2 => EffectiveCommentPolicy::RedactNonAscii,
                AnonymizationLevel::L3 => EffectiveCommentPolicy::Strip,
            },
            CommentPolicy::Keep => EffectiveCommentPolicy::Keep,
            CommentPolicy::RedactNonAscii => EffectiveCommentPolicy::RedactNonAscii,
            CommentPolicy::Strip => EffectiveCommentPolicy::Strip,
        }
    }
}

/// Category of an L1 sensitive token masked deterministically in the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L1Category {
    Secret,
    AwsKey,
    Jwt,
    PrivateKey,
    Password,
    IpAddress,
    InternalDomain,
    Email,
    LocalPath,
}

impl L1Category {
    /// Deterministic safe prefix used for structured token placeholders.
    pub fn placeholder_prefix(self) -> &'static str {
        match self {
            L1Category::Secret => "COSVEIL_SECRET_",
            L1Category::AwsKey => "COSVEIL_AWSKEY_",
            L1Category::Jwt => "COSVEIL_JWT_",
            L1Category::PrivateKey => "COSVEIL_PRIVKEY_",
            L1Category::Password => "COSVEIL_PASS_",
            L1Category::IpAddress => "198.51.100.",
            L1Category::InternalDomain => "svc-",
            L1Category::Email => "user",
            L1Category::LocalPath => "/workspace/masked_path_",
        }
    }
}

/// Supported file & language classifications for CoSVeil analysis and synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanguageKind {
    Java,
    Go,
    Python,
    Proto,
    Sql,
    Yaml,
    Xml,
    Properties,
    Json,
    Toml,
    Markdown,
    Env,
    GoMod,
    PlainText,
    Binary,
}

impl LanguageKind {
    /// Classify a file based on filename and extension.
    /// Binary content sniffing should still be performed on raw bytes before text processing.
    pub fn from_path(path: &Path) -> Self {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if file_name == "go.mod" {
            return LanguageKind::GoMod;
        }
        if file_name == ".env" || file_name.starts_with(".env.") {
            return LanguageKind::Env;
        }

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        match ext.as_str() {
            "java" => LanguageKind::Java,
            "go" => LanguageKind::Go,
            "py" | "pyi" => LanguageKind::Python,
            "proto" => LanguageKind::Proto,
            "pyc" | "pyo" => LanguageKind::Binary,
            "sql" => LanguageKind::Sql,
            "yml" | "yaml" => LanguageKind::Yaml,
            "xml" => LanguageKind::Xml,
            "properties" => LanguageKind::Properties,
            "json" => LanguageKind::Json,
            "toml" => LanguageKind::Toml,
            "md" | "markdown" => LanguageKind::Markdown,
            "env" => LanguageKind::Env,
            "png" | "jpg" | "jpeg" | "gif" | "ico" | "bmp" | "webp" | "pdf" | "zip" | "gz"
            | "tar" | "jar" | "war" | "class" | "exe" | "dll" | "so" | "dylib" | "wasm"
            | "woff" | "woff2" | "ttf" | "otf" | "eot" | "bin" | "dat" | "db" | "sqlite" => {
                LanguageKind::Binary
            }
            _ => LanguageKind::PlainText,
        }
    }

    /// Returns true if this file is a first-class parsed programming language.
    pub fn is_source_code(self) -> bool {
        matches!(
            self,
            LanguageKind::Java | LanguageKind::Go | LanguageKind::Python | LanguageKind::Proto
        )
    }

    /// Returns true if this file is a synchronized config/data/text format.
    pub fn is_config_or_data(self) -> bool {
        matches!(
            self,
            LanguageKind::Sql
                | LanguageKind::Yaml
                | LanguageKind::Xml
                | LanguageKind::Properties
                | LanguageKind::Json
                | LanguageKind::Toml
                | LanguageKind::Markdown
                | LanguageKind::Env
                | LanguageKind::GoMod
        )
    }
}

/// Overall casing convention of a compound identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStyle {
    Lower,
    Upper,
    Pascal,
    Camel,
    Snake,
    ScreamingSnake,
    Kebab,
    ScreamingKebab,
    Mixed,
}

/// Casing of a single word segment inside an identifier (preserving acronyms like `ID`, `DTO`, `HTTP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentCase {
    Lower,
    Title,
    Upper,
}

/// One tokenized segment of an identifier (e.g. `Subsidiaries` inside `getSubsidiariesByPayroll`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifierSegment {
    /// Original exact text of the segment.
    pub raw: String,
    /// Canonical lowercase singular form of the segment.
    pub normalized: String,
    /// Casing pattern of this segment.
    pub case: SegmentCase,
    /// Whether this segment was observed in plural form.
    pub is_plural: bool,
    /// Delimiter directly preceding this segment, if any (`_`, `-`, `.`, `/`).
    pub delimiter_before: Option<char>,
}

/// Metadata for one bijective business stem mapping in the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StemEntry {
    /// Canonical lowercase singular original business stem (e.g. `"payroll"`, `"subsidiary"`).
    pub original: String,
    /// Canonical lowercase singular fake stem (e.g. `"velrik"`, `"torvek"`).
    pub fake: String,
    /// Exact plural form of the original stem if observed or irregular (e.g. `"subsidiaries"`).
    pub original_plural: Option<String>,
    /// Canonical plural form of the fake stem (e.g. `"velriks"`).
    pub fake_plural: String,
    /// True if explicitly pinned by the user in `.cosveil/config.toml`.
    pub pinned: bool,
}

/// Byte span `[start, end)` into a UTF-8 source buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Span { start, end }
    }

    pub fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

/// Semantic kind of an extracted token from a language analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Package,
    Import,
    TypeDecl,
    ClassDecl,
    InterfaceDecl,
    StructDecl,
    EnumDecl,
    FunctionDecl,
    MethodDecl,
    ConstructorDecl,
    FieldDecl,
    VariableDecl,
    ConstantDecl,
    ParameterDecl,
    IdentifierRef,
    StructTag,
    Annotation,
    SqlIdentifier,
    ConfigKey,
    ConfigValue,
    XmlAttribute,
    StringLiteral,
    Comment,
}

/// Visibility level of a declaration (critical for preserving Go exported/unexported semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Protected,
    Internal,
    Private,
    Unknown,
}

/// A token extracted by a [`crate::lang::LanguageAnalyzer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedToken {
    pub span: Span,
    pub text: String,
    pub kind: SymbolKind,
    pub visibility: Visibility,
    /// True if this token belongs to a protected keyword, stdlib, or external import.
    pub protected: bool,
}

/// A comment region discovered in a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentSpan {
    pub span: Span,
    pub is_block: bool,
    pub is_doc: bool,
    pub has_non_ascii: bool,
}

/// A string literal region discovered in a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringSpan {
    pub span: Span,
    pub is_raw: bool,
    pub is_struct_tag: bool,
    pub has_non_ascii: bool,
}

/// An import / dependency statement discovered in Java, Go, or config files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportInfo {
    pub raw_path: String,
    pub span: Span,
    pub is_external_protected: bool,
    pub alias: Option<String>,
}

/// Exact attribute-value spans used to resolve local MyBatis mapper dependencies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyBatisDependencies {
    pub namespace: Option<Span>,
    pub types: Vec<Span>,
    pub statement_refs: Vec<Span>,
}

/// Complete static analysis summary for a single text file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAnalysis {
    pub language: Option<LanguageKind>,
    pub package_name: Option<String>,
    /// Parser-confirmed coordinates and domain-noun contexts (never serialized into prompts).
    #[serde(default)]
    pub structural_spans: Vec<(String, Span)>,
    /// Owner offset, groupId vs artifactId, value span. Pair siblings, not adjacent text.
    #[serde(default)]
    pub maven_coordinates: Vec<(usize, bool, Span)>,
    /// Offsets of <parent> elements among the coordinates above.
    #[serde(default)]
    pub maven_parents: BTreeSet<usize>,
    /// SQL spans preserved by role: grammar and conservatively shared contextual names.
    #[serde(default)]
    pub sql_keywords: BTreeSet<Span>,
    /// XML attribute values naming Java types (not SQL columns, properties or arbitrary text).
    #[serde(default)]
    pub java_type_values: Vec<Span>,
    /// Dependency facts for a mapper document, not arbitrary XML with a type attribute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mybatis: Option<MyBatisDependencies>,
    /// Reflective MyBatis property/statement references, separate from database column names.
    #[serde(default)]
    pub java_binding_values: Vec<Span>,
    /// Primary public type name in Java (must stay synced with filename).
    pub public_type_name: Option<String>,
    pub imports: Vec<ImportInfo>,
    pub tokens: Vec<ExtractedToken>,
    pub comments: Vec<CommentSpan>,
    pub strings: Vec<StringSpan>,
    /// Literal-only Python ranges exclude f-string interpolation; offsets refer to source bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub python_literal_parts: Vec<(Span, bool)>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub python_syntax_valid: bool,
    /// Simple identifier names imported from protected external libraries/stdlib in this file.
    pub protected_identifiers: BTreeSet<String>,
    /// Candidate lowercase stems discovered in this file that may represent domain terms.
    pub candidate_stems: BTreeSet<String>,
    /// Internal/private declarations eligible for L3 obfuscation.
    pub local_symbols: Vec<ExtractedToken>,
}

/// Severity of a privacy audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Category of an offline privacy audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    VaultLeak,
    HighEntropySecret,
    AwsKey,
    JwtToken,
    PrivateKey,
    ConnectionSecret,
    EmailAddress,
    InternalIp,
    InternalDomain,
    LocalPath,
    NonAsciiText,
    UnknownVocabulary,
    OpaqueBinary,
    Symlink,
    GitHistoryLeak,
}

impl fmt::Display for FindingCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            FindingCategory::VaultLeak => "vault_leak",
            FindingCategory::HighEntropySecret => "high_entropy_secret",
            FindingCategory::AwsKey => "aws_key",
            FindingCategory::JwtToken => "jwt_token",
            FindingCategory::PrivateKey => "private_key",
            FindingCategory::ConnectionSecret => "connection_secret",
            FindingCategory::EmailAddress => "email_address",
            FindingCategory::InternalIp => "internal_ip",
            FindingCategory::InternalDomain => "internal_domain",
            FindingCategory::LocalPath => "local_path",
            FindingCategory::NonAsciiText => "non_ascii_text",
            FindingCategory::UnknownVocabulary => "unknown_vocabulary",
            FindingCategory::OpaqueBinary => "opaque_binary",
            FindingCategory::Symlink => "symlink",
            FindingCategory::GitHistoryLeak => "git_history_leak",
        };
        write!(f, "{}", label)
    }
}

/// One concrete finding produced by `cosveil audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub severity: Severity,
    pub category: FindingCategory,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub message: String,
}

/// Full offline privacy audit report for a shadow directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub target_dir: PathBuf,
    pub files_scanned: usize,
    pub findings: Vec<AuditFinding>,
    pub unknown_vocabulary: BTreeSet<String>,
    pub risk_score: u32,
    pub passed: bool,
}

impl AuditReport {
    /// Exit code convention: `0` when clean, `2` when blocking findings exist.
    pub fn exit_code(&self) -> i32 {
        if self.passed {
            0
        } else {
            2
        }
    }

    /// Return deduplicated relative paths of any opaque/binary files reported in `findings`.
    pub fn opaque_files(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for f in &self.findings {
            if f.category == FindingCategory::OpaqueBinary && !out.contains(&f.file.as_str()) {
                out.push(f.file.as_str());
            }
        }
        out
    }
}

/// Kind of filesystem change observed in the shadow repository since baseline commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Modified,
    Added,
    Deleted,
    Renamed {
        from_shadow: String,
        from_original: String,
    },
}

/// One planned restore operation from shadow workspace back to the original repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreFileOp {
    pub kind: FileChangeKind,
    pub shadow_rel_path: String,
    pub original_rel_path: String,
    pub unified_diff: String,
    pub new_content: Option<Vec<u8>>,
    pub is_binary: bool,
}

/// A conflict detected when the original repository changed after export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictItem {
    pub original_rel_path: String,
    pub shadow_rel_path: String,
    pub reason: String,
}

/// Complete restore plan produced by `--dry-run` or executed by `--apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePlan {
    pub shadow_dir: PathBuf,
    pub original_repo: PathBuf,
    pub baseline_commit: String,
    #[serde(default)]
    pub plan_digest: String,
    pub operations: Vec<RestoreFileOp>,
    pub conflicts: Vec<ConflictItem>,
    pub applied: bool,
}

/// Summary returned by `cosveil init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitReport {
    pub repo_root: PathBuf,
    pub files_scanned: usize,
    pub l1_tokens_discovered: usize,
    pub stems_mapped: usize,
    #[serde(default)]
    pub findings: Vec<crate::discovery::Finding>,
    #[serde(default)]
    pub auto_protected_dependencies: std::collections::BTreeSet<String>,
    pub gitignore_updated: bool,
    pub config_path: PathBuf,
    pub vault_path: PathBuf,
}

/// Summary returned by `cosveil export`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReport {
    pub original_repo: PathBuf,
    pub shadow_dir: PathBuf,
    pub level: AnonymizationLevel,
    pub files_exported: usize,
    pub binary_files_copied: usize,
    pub baseline_commit: String,
    pub state_path: PathBuf,
}

/// Normalize a relative path to forward-slash POSIX notation without leading `./`.
pub fn normalize_rel_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_start_matches("./").trim_start_matches('/');
    trimmed.to_string()
}

/// Normalize an arbitrary filesystem path string for cross-platform lookup keys (e.g. shadow dirs).
pub fn normalize_fs_key(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut s = resolved.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = s.strip_prefix("//?/") {
        s = stripped.to_string();
    }
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

/// Compute lowercase hexadecimal SHA-256 digest of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Detected text encoding for reversible UTF-8 / UTF-16 decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16LeBom,
    Utf16BeBom,
    Utf16Le,
    Utf16Be,
}

fn is_printable_ascii_or_ws(b: u8) -> bool {
    b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7E).contains(&b)
}

fn decode_utf16_slice(bytes: &[u8], little_endian: bool) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            if little_endian {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();

    let mut out = String::with_capacity(units.len());
    for decoded in std::char::decode_utf16(units.into_iter()) {
        match decoded {
            Ok('\0') => return None,
            Ok(ch) => out.push(ch),
            Err(_) => return None,
        }
    }
    Some(out)
}

fn is_plausible_decoded_text(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let mut total = 0usize;
    let mut clean = 0usize;
    for ch in s.chars() {
        total += 1;
        if ch == '\t' || ch == '\n' || ch == '\r' || !ch.is_control() {
            clean += 1;
        }
    }
    clean * 100 >= total * 85
}

/// Decode raw bytes as UTF-8 (with or without BOM) or UTF-16 LE/BE (with BOM or obvious
/// BOM-less ASCII-heavy UTF-16 text), returning both the decoded UTF-8 `String` (without BOM)
/// and the detected [`TextEncoding`]. Returns `None` for opaque binary payloads.
pub fn decode_text_with_encoding(bytes: &[u8]) -> Option<(String, TextEncoding)> {
    if bytes.is_empty() {
        return Some((String::new(), TextEncoding::Utf8));
    }

    // 1. UTF-8 BOM (`EF BB BF`)
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let rest = &bytes[3..];
        if !rest.contains(&0u8) {
            if let Ok(s) = std::str::from_utf8(rest) {
                return Some((s.to_string(), TextEncoding::Utf8Bom));
            }
        }
        return None;
    }

    // 2. UTF-16 LE BOM (`FF FE`), excluding UTF-32 LE BOM (`FF FE 00 00`)
    if bytes.starts_with(&[0xFF, 0xFE]) && !(bytes.len() >= 4 && bytes[2] == 0 && bytes[3] == 0) {
        if let Some(s) = decode_utf16_slice(&bytes[2..], true) {
            return Some((s, TextEncoding::Utf16LeBom));
        }
        return None;
    }

    // 3. UTF-16 BE BOM (`FE FF`)
    if bytes.starts_with(&[0xFE, 0xFF]) {
        if let Some(s) = decode_utf16_slice(&bytes[2..], false) {
            return Some((s, TextEncoding::Utf16BeBom));
        }
        return None;
    }

    // 4. Plain UTF-8 without embedded NUL bytes
    if !bytes.contains(&0u8) {
        if let Ok(s) = std::str::from_utf8(bytes) {
            return Some((s.to_string(), TextEncoding::Utf8));
        }
    }

    // 5. BOM-less UTF-16 LE / BE heuristic for ASCII-heavy config/source files
    if bytes.len() >= 4 && bytes.len() % 2 == 0 {
        let sample_len = (bytes.len().min(4096) / 2) * 2;
        let pair_count = sample_len / 2;
        let mut le_ascii = 0usize;
        let mut be_ascii = 0usize;
        for chunk in bytes[..sample_len].chunks_exact(2) {
            if chunk[1] == 0 && is_printable_ascii_or_ws(chunk[0]) {
                le_ascii += 1;
            }
            if chunk[0] == 0 && is_printable_ascii_or_ws(chunk[1]) {
                be_ascii += 1;
            }
        }
        if le_ascii * 10 >= pair_count * 6 && be_ascii * 10 < pair_count {
            if let Some(s) = decode_utf16_slice(bytes, true) {
                if is_plausible_decoded_text(&s) {
                    return Some((s, TextEncoding::Utf16Le));
                }
            }
        } else if be_ascii * 10 >= pair_count * 6 && le_ascii * 10 < pair_count {
            if let Some(s) = decode_utf16_slice(bytes, false) {
                if is_plausible_decoded_text(&s) {
                    return Some((s, TextEncoding::Utf16Be));
                }
            }
        }
    }

    None
}

/// Re-encode a decoded string back to its original [`TextEncoding`] bytes.
pub fn encode_text_with_encoding(text: &str, encoding: TextEncoding) -> Vec<u8> {
    match encoding {
        TextEncoding::Utf8 => text.as_bytes().to_vec(),
        TextEncoding::Utf8Bom => {
            let mut out = Vec::with_capacity(3 + text.len());
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            out.extend_from_slice(text.as_bytes());
            out
        }
        TextEncoding::Utf16LeBom => {
            let mut out = Vec::with_capacity(2 + text.len() * 2);
            out.extend_from_slice(&[0xFF, 0xFE]);
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        TextEncoding::Utf16BeBom => {
            let mut out = Vec::with_capacity(2 + text.len() * 2);
            out.extend_from_slice(&[0xFE, 0xFF]);
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            out
        }
        TextEncoding::Utf16Le => {
            let mut out = Vec::with_capacity(text.len() * 2);
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        TextEncoding::Utf16Be => {
            let mut out = Vec::with_capacity(text.len() * 2);
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            out
        }
    }
}

/// Cleanly decode raw bytes as UTF-8 (with or without BOM) or UTF-16 LE/BE (with BOM or
/// obvious BOM-less ASCII-heavy text). Returns `None` for opaque binary files.
///
/// Callers handling arbitrary repository files should prefer `decode_text_utf8_or_utf16`
/// (or `decode_text_with_encoding`) over `String::from_utf8` so UTF-16 config files are
/// inspected and anonymized rather than silently treated as opaque binaries.
pub fn decode_text_utf8_or_utf16(bytes: &[u8]) -> Option<String> {
    decode_text_with_encoding(bytes).map(|(s, _)| s)
}

/// Detect whether raw bytes look like an opaque binary file (neither valid UTF-8 nor UTF-16 text).
///
/// NOTE: Returns `false` for decodable UTF-16 files as well as UTF-8 files; callers should
/// decode via [`decode_text_utf8_or_utf16`] (or [`decode_text_with_encoding`]) rather than
/// assuming `std::str::from_utf8` will succeed.
pub fn is_likely_binary(bytes: &[u8]) -> bool {
    decode_text_utf8_or_utf16(bytes).is_none()
}

/// Current Unix timestamp in seconds.
pub fn unix_timestamp_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_parsing_and_comment_policy_resolution() {
        assert_eq!("l1".parse::<AnonymizationLevel>().unwrap(), AnonymizationLevel::L1);
        assert_eq!("L2".parse::<AnonymizationLevel>().unwrap(), AnonymizationLevel::L2);
        assert_eq!("l3".parse::<AnonymizationLevel>().unwrap(), AnonymizationLevel::L3);
        assert!("l4".parse::<AnonymizationLevel>().is_err());

        assert_eq!(
            CommentPolicy::Auto.resolve(AnonymizationLevel::L1),
            EffectiveCommentPolicy::Keep
        );
        assert_eq!(
            CommentPolicy::Auto.resolve(AnonymizationLevel::L2),
            EffectiveCommentPolicy::RedactNonAscii
        );
        assert_eq!(
            CommentPolicy::Auto.resolve(AnonymizationLevel::L3),
            EffectiveCommentPolicy::Strip
        );
        assert_eq!(
            CommentPolicy::Keep.resolve(AnonymizationLevel::L3),
            EffectiveCommentPolicy::Keep
        );
    }

    #[test]
    fn language_classification_and_path_normalization() {
        assert_eq!(LanguageKind::from_path(Path::new("App.java")), LanguageKind::Java);
        assert_eq!(LanguageKind::from_path(Path::new("ledger.go")), LanguageKind::Go);
        assert_eq!(LanguageKind::from_path(Path::new("go.mod")), LanguageKind::GoMod);
        assert_eq!(LanguageKind::from_path(Path::new(".env.prod")), LanguageKind::Env);
        assert_eq!(LanguageKind::from_path(Path::new("V1__init.sql")), LanguageKind::Sql);
        assert_eq!(LanguageKind::from_path(Path::new("application.yml")), LanguageKind::Yaml);
        assert_eq!(LanguageKind::from_path(Path::new("pom.xml")), LanguageKind::Xml);
        assert_eq!(LanguageKind::from_path(Path::new("logo.png")), LanguageKind::Binary);

        assert_eq!(
            normalize_rel_path(Path::new(".\\src\\main\\java\\App.java")),
            "src/main/java/App.java"
        );
        assert!(!is_likely_binary(b"hello world\n"));
        assert!(is_likely_binary(&[0x89, 0x50, 0x4E, 0x47, 0x00, 0x0A]));
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn audit_report_exit_codes() {
        let clean = AuditReport {
            target_dir: PathBuf::from("shadow"),
            files_scanned: 3,
            findings: Vec::new(),
            unknown_vocabulary: BTreeSet::new(),
            risk_score: 0,
            passed: true,
        };
        assert_eq!(clean.exit_code(), 0);

        let blocked = AuditReport {
            passed: false,
            risk_score: 80,
            findings: vec![AuditFinding {
                severity: Severity::High,
                category: FindingCategory::OpaqueBinary,
                file: "assets/logo.png".to_string(),
                line: 0,
                snippet: String::new(),
                message: "opaque binary file".to_string(),
            }],
            ..clean
        };
        assert_eq!(blocked.exit_code(), 2);
        assert_eq!(blocked.opaque_files(), vec!["assets/logo.png"]);
    }

    #[test]
    fn finding_category_new_variants_display_and_serde() {
        for (cat, expected) in [
            (FindingCategory::OpaqueBinary, "opaque_binary"),
            (FindingCategory::Symlink, "symlink"),
            (FindingCategory::GitHistoryLeak, "git_history_leak"),
        ] {
            assert_eq!(cat.to_string(), expected);
            let json = serde_json::to_string(&cat).unwrap();
            assert_eq!(json, format!("\"{}\"", expected));
            let back: FindingCategory = serde_json::from_str(&json).unwrap();
            assert_eq!(back, cat);
        }
    }

    #[test]
    fn decode_text_utf8_and_utf16_variants_and_binary_rejection() {
        // Plain UTF-8 & UTF-8 BOM
        assert_eq!(
            decode_text_utf8_or_utf16(b"password=Secret123\n").as_deref(),
            Some("password=Secret123\n")
        );
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice("密码=Secret123".as_bytes());
        let (decoded_bom, enc_bom) = decode_text_with_encoding(&utf8_bom).unwrap();
        assert_eq!(enc_bom, TextEncoding::Utf8Bom);
        assert_eq!(decoded_bom, "密码=Secret123");
        assert_eq!(encode_text_with_encoding(&decoded_bom, enc_bom), utf8_bom);

        // UTF-16 LE with BOM (incl. CJK)
        let sample = "db.password=Pr0d#Secret99\n# 中文配置\n";
        let le_bom = encode_text_with_encoding(sample, TextEncoding::Utf16LeBom);
        assert!(!is_likely_binary(&le_bom));
        assert_eq!(decode_text_utf8_or_utf16(&le_bom).as_deref(), Some(sample));
        assert_eq!(
            decode_text_with_encoding(&le_bom).unwrap().1,
            TextEncoding::Utf16LeBom
        );

        // UTF-16 BE with BOM
        let be_bom = encode_text_with_encoding(sample, TextEncoding::Utf16BeBom);
        assert!(!is_likely_binary(&be_bom));
        assert_eq!(decode_text_utf8_or_utf16(&be_bom).as_deref(), Some(sample));
        assert_eq!(
            decode_text_with_encoding(&be_bom).unwrap().1,
            TextEncoding::Utf16BeBom
        );

        // BOM-less UTF-16 LE & BE ASCII-heavy config
        let ascii_cfg = "jdbc.password=TopSecret#2026\nhost=10.24.8.15\n";
        let le_raw = encode_text_with_encoding(ascii_cfg, TextEncoding::Utf16Le);
        assert!(!is_likely_binary(&le_raw));
        assert_eq!(
            decode_text_utf8_or_utf16(&le_raw).as_deref(),
            Some(ascii_cfg)
        );
        let be_raw = encode_text_with_encoding(ascii_cfg, TextEncoding::Utf16Be);
        assert!(!is_likely_binary(&be_raw));
        assert_eq!(
            decode_text_utf8_or_utf16(&be_raw).as_deref(),
            Some(ascii_cfg)
        );

        // True opaque binaries (PNG, ZIP/JAR, NUL-embedded garbage) must return None
        let png_stub: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D];
        assert!(decode_text_utf8_or_utf16(png_stub).is_none());
        assert!(is_likely_binary(png_stub));

        let zip_stub: &[u8] = &[0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0xFF, 0xFE];
        assert!(decode_text_utf8_or_utf16(zip_stub).is_none());
        assert!(is_likely_binary(zip_stub));
    }
}

