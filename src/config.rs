//! Configuration (`.cosveil/config.toml`) and shadow baseline state (`.cosveil/shadow-state.json`).
//!
//! Invariant: `.cosveil/` lives EXCLUSIVELY inside the original repository and is NEVER exported
//! into any shadow workspace.

use crate::types::{
    normalize_fs_key, normalize_rel_path, AnonymizationLevel, CommentPolicy, CosveilError,
    EffectiveCommentPolicy, Result,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Replace a metadata file only after its complete new contents have been flushed.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp =
        tempfile::NamedTempFile::new_in(parent).map_err(|e| CosveilError::io(path, e))?;
    temp.write_all(bytes)
        .and_then(|_| temp.as_file().sync_all())
        .map_err(|e| CosveilError::io(path, e))?;
    temp.persist(path)
        .map_err(|e| CosveilError::io(path, e.error))?;
    Ok(())
}

/// Directory name inside the original repository storing CoSVeil metadata.
pub const COSVEIL_DIR: &str = ".cosveil";
/// Configuration filename inside `.cosveil/`.
pub const CONFIG_FILE: &str = "config.toml";
/// Bijective mapping vault filename inside `.cosveil/`.
pub const VAULT_FILE: &str = "vault.json";
/// Shadow export baseline tracking filename inside `.cosveil/`.
pub const SHADOW_STATE_FILE: &str = "shadow-state.json";
/// Current schema version for `config.toml` and `shadow-state.json`.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Return `<repo_root>/.cosveil`.
pub fn cosveil_dir(repo_root: &Path) -> PathBuf {
    repo_root.join(COSVEIL_DIR)
}

/// Return `<repo_root>/.cosveil/config.toml`.
pub fn config_path(repo_root: &Path) -> PathBuf {
    cosveil_dir(repo_root).join(CONFIG_FILE)
}

/// Return `<repo_root>/.cosveil/vault.json`.
pub fn vault_path(repo_root: &Path) -> PathBuf {
    cosveil_dir(repo_root).join(VAULT_FILE)
}

/// Return `<repo_root>/.cosveil/shadow-state.json`.
pub fn shadow_state_path(repo_root: &Path) -> PathBuf {
    cosveil_dir(repo_root).join(SHADOW_STATE_FILE)
}

/// Returns true if `<repo_root>/.cosveil/config.toml` and `vault.json` exist.
pub fn is_initialized(repo_root: &Path) -> bool {
    config_path(repo_root).is_file() && vault_path(repo_root).is_file()
}

fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

fn default_true() -> bool {
    true
}

fn default_entropy_threshold() -> f64 {
    4.2
}

fn default_min_secret_len() -> usize {
    20
}

fn default_ignore_patterns() -> Vec<String> {
    vec![
        ".git/".to_string(),
        ".cosveil/".to_string(),
        "target/".to_string(),
        "build/".to_string(),
        "dist/".to_string(),
        "node_modules/".to_string(),
        ".idea/".to_string(),
        ".vscode/".to_string(),
        "*.class".to_string(),
        "*.jar".to_string(),
        "__pycache__/".to_string(),
        "*.pyc".to_string(),
        ".venv/".to_string(),
        "*.war".to_string(),
    ]
}

/// L1 deterministic secret & infrastructure masking controls.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct L1Config {
    #[serde(default = "default_true")]
    pub mask_secrets: bool,
    #[serde(default = "default_true")]
    pub mask_passwords: bool,
    #[serde(default = "default_true")]
    pub mask_ips: bool,
    #[serde(default = "default_true")]
    pub mask_domains: bool,
    #[serde(default = "default_true")]
    pub mask_emails: bool,
    #[serde(default = "default_true")]
    pub mask_local_paths: bool,
    #[serde(default = "default_entropy_threshold")]
    pub entropy_threshold: f64,
    #[serde(default = "default_min_secret_len")]
    pub min_secret_len: usize,
}

impl Default for L1Config {
    fn default() -> Self {
        L1Config {
            mask_secrets: true,
            mask_passwords: true,
            mask_ips: true,
            mask_domains: true,
            mask_emails: true,
            mask_local_paths: true,
            entropy_threshold: default_entropy_threshold(),
            min_secret_len: default_min_secret_len(),
        }
    }
}

/// Settings for the offline pre-flight privacy gate (`cosveil audit`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_entropy_threshold")]
    pub entropy_threshold: f64,
    #[serde(default = "default_min_secret_len")]
    pub min_secret_len: usize,
    #[serde(default = "default_true")]
    pub check_non_ascii: bool,
    #[serde(default = "default_true")]
    pub check_unknown_vocab: bool,
    /// Additional lowercase tokens explicitly permitted by the user during audit.
    #[serde(default)]
    pub allowed_unknown_words: BTreeSet<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        AuditConfig {
            entropy_threshold: default_entropy_threshold(),
            min_secret_len: default_min_secret_len(),
            check_non_ascii: true,
            check_unknown_vocab: true,
            allowed_unknown_words: BTreeSet::new(),
        }
    }
}

/// Root `.cosveil/config.toml` schema.
///
/// NOTE: Scalar and array fields precede table/map fields (`l1`, `audit`, `stem_glossary`)
/// to guarantee clean TOML serialization under `toml 0.5`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub default_level: AnonymizationLevel,
    #[serde(default)]
    pub comment_policy: CommentPolicy,
    /// Extra lowercase business stems forced into anonymization even if short or dictionary-like.
    #[serde(default)]
    pub force_anonymize_stems: BTreeSet<String>,
    /// Extra lowercase words/identifiers that MUST NEVER be renamed.
    #[serde(default)]
    pub protected_words: BTreeSet<String>,
    /// Extra import/package prefixes that MUST NEVER be renamed.
    #[serde(default)]
    pub protected_imports: BTreeSet<String>,
    /// Effective discovery input only: a project's own module is not an external Git-host dependency.
    #[serde(skip)]
    pub internal_go_modules: BTreeSet<String>,
    /// Path/glob patterns skipped during scan, export, and audit (in addition to `.gitignore`).
    #[serde(default = "default_ignore_patterns")]
    pub ignore_patterns: Vec<String>,
    /// L1 deterministic masking settings.
    #[serde(default)]
    pub l1: L1Config,
    /// Offline privacy audit gate settings.
    #[serde(default)]
    pub audit: AuditConfig,
    /// Optional explicit pinned stem mappings: `original_lowercase_stem = "fake_lowercase_stem"`.
    #[serde(default, rename = "stems", alias = "stem_glossary")]
    pub stem_glossary: BTreeMap<String, String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            schema_version: CONFIG_SCHEMA_VERSION,
            default_level: AnonymizationLevel::L2,
            comment_policy: CommentPolicy::Auto,
            stem_glossary: BTreeMap::new(),
            force_anonymize_stems: BTreeSet::new(),
            protected_words: BTreeSet::new(),
            protected_imports: BTreeSet::new(),
            internal_go_modules: BTreeSet::new(),
            ignore_patterns: default_ignore_patterns(),
            l1: L1Config::default(),
            audit: AuditConfig::default(),
        }
    }
}

impl Config {
    /// Load `.cosveil/config.toml` from `repo_root`.
    pub fn load(repo_root: &Path) -> Result<Self> {
        let path = config_path(repo_root);
        if !path.is_file() {
            return Err(CosveilError::NotInitialized(repo_root.to_path_buf()));
        }
        Self::load_from_path(&path)
    }

    /// Load a configuration file from an explicit path.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|e| CosveilError::io(path, e))?;
        let cfg: Config = toml::from_str(&raw).map_err(|e| {
            CosveilError::Config(format!("failed to parse '{}': {}", path.display(), e))
        })?;
        Ok(cfg)
    }

    /// Save `.cosveil/config.toml` inside `repo_root`.
    pub fn save(&self, repo_root: &Path) -> Result<PathBuf> {
        let dir = cosveil_dir(repo_root);
        fs::create_dir_all(&dir).map_err(|e| CosveilError::io(&dir, e))?;
        let path = config_path(repo_root);
        self.save_to_path(&path)?;
        Ok(path)
    }

    /// Save configuration to an explicit path in pretty TOML format.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| CosveilError::io(parent, e))?;
        }
        let encoded = toml::to_string_pretty(self)
            .map_err(|e| CosveilError::Config(format!("failed to serialize config: {}", e)))?;
        fs::write(path, encoded).map_err(|e| CosveilError::io(path, e))?;
        Ok(())
    }

    /// Validate configuration invariants before running `init`, `export`, or `restore`.
    ///
    /// `reserved_words` should contain built-in protected keywords, stdlib symbols, and English words
    /// so custom glossary entries cannot silently shadow protected vocabulary.
    pub fn validate(&self, reserved_words: &BTreeSet<String>) -> Result<()> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(CosveilError::Config(format!(
                "unsupported config schema_version {} (expected {})",
                self.schema_version, CONFIG_SCHEMA_VERSION
            )));
        }

        if self.l1.entropy_threshold <= 0.0 || !self.l1.entropy_threshold.is_finite() {
            return Err(CosveilError::Config(
                "l1.entropy_threshold must be a positive finite number".to_string(),
            ));
        }

        if self.audit.entropy_threshold <= 0.0 || !self.audit.entropy_threshold.is_finite() {
            return Err(CosveilError::Config(
                "audit.entropy_threshold must be a positive finite number".to_string(),
            ));
        }

        let protected_lower: BTreeSet<String> = self
            .protected_words
            .iter()
            .map(|w| w.trim().to_ascii_lowercase())
            .collect();

        let reserved_lower: BTreeSet<String> = reserved_words
            .iter()
            .map(|w| w.trim().to_ascii_lowercase())
            .collect();

        // Collect all normalized original stems first to detect cross-mapping collisions.
        let mut normalized_originals: BTreeSet<String> = BTreeSet::new();
        for orig in self.stem_glossary.keys() {
            let orig_norm = orig.trim().to_ascii_lowercase();
            if orig_norm.is_empty() {
                return Err(CosveilError::Config(
                    "stem_glossary contains an empty original stem".to_string(),
                ));
            }
            if !normalized_originals.insert(orig_norm.clone()) {
                return Err(CosveilError::Config(format!(
                    "stem_glossary contains duplicate original stem '{}' (case-insensitive)",
                    orig_norm
                )));
            }
        }

        let mut used_fakes: BTreeMap<String, String> = BTreeMap::new();
        let mut used_fake_plurals: BTreeMap<String, String> = BTreeMap::new();

        for (orig_raw, fake_raw) in &self.stem_glossary {
            let orig = orig_raw.trim().to_ascii_lowercase();
            let fake = fake_raw.trim().to_ascii_lowercase();

            if !is_valid_stem_identifier(&fake) {
                return Err(CosveilError::Config(format!(
                    "stem_glossary target '{}' for '{}' must be >= 2 ASCII lowercase alphanumeric chars starting with a letter",
                    fake_raw, orig_raw
                )));
            }

            if protected_lower.contains(&fake) {
                return Err(CosveilError::Config(format!(
                    "stem_glossary target '{}' for '{}' collides with protected_words",
                    fake, orig
                )));
            }

            if reserved_lower.contains(&fake) {
                return Err(CosveilError::Config(format!(
                    "stem_glossary target '{}' for '{}' collides with a reserved keyword/stdlib/dictionary word",
                    fake, orig
                )));
            }

            if normalized_originals.contains(&fake) && fake != orig {
                return Err(CosveilError::Config(format!(
                    "stem_glossary target '{}' for '{}' collides with another original stem in stem_glossary",
                    fake, orig
                )));
            }

            if let Some(prev_orig) = used_fakes.insert(fake.clone(), orig.clone()) {
                return Err(CosveilError::Config(format!(
                    "duplicate stem_glossary target '{}': mapped by both '{}' and '{}'",
                    fake, prev_orig, orig
                )));
            }

            let fake_plural = format!("{}s", fake);
            if let Some(prev_orig) = used_fake_plurals.insert(fake_plural.clone(), orig.clone()) {
                return Err(CosveilError::Config(format!(
                    "plural stem collision on '{}' between '{}' and '{}'",
                    fake_plural, prev_orig, orig
                )));
            }
        }

        // Also ensure no fake target equals another fake's plural (e.g. `xeno` and `xenos`).
        for (fake, orig) in &used_fakes {
            if let Some(plural_owner) = used_fake_plurals.get(fake) {
                if plural_owner != orig {
                    return Err(CosveilError::Config(format!(
                        "stem_glossary target '{}' for '{}' collides with plural form of '{}'",
                        fake, orig, plural_owner
                    )));
                }
            }
        }

        Ok(())
    }

    /// Check whether a relative path should be skipped based on hard-coded safety ignores
    /// (`.git/`, `.cosveil/`) and configured `ignore_patterns`.
    pub fn should_ignore(&self, rel_path: &Path) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return false;
        }
        if matches_dir_segment(&norm, ".git") || matches_dir_segment(&norm, COSVEIL_DIR) {
            return true;
        }
        for pat in &self.ignore_patterns {
            if matches_simple_pattern(&norm, pat) {
                return true;
            }
        }
        false
    }
}

/// Validates that a canonical fake stem is a clean ASCII identifier suitable for casing transforms.
pub fn is_valid_stem_identifier(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn matches_dir_segment(norm_path: &str, segment: &str) -> bool {
    norm_path == segment
        || norm_path.starts_with(&format!("{}/", segment))
        || norm_path.contains(&format!("/{}/", segment))
        || norm_path.ends_with(&format!("/{}", segment))
}

fn matches_simple_pattern(norm_path: &str, pattern: &str) -> bool {
    let p = pattern.trim().replace('\\', "/");
    if p.is_empty() || p.starts_with('#') {
        return false;
    }
    if let Some(dir_name) = p.strip_suffix('/') {
        let clean = dir_name.trim_start_matches("./").trim_start_matches('/');
        return matches_dir_segment(norm_path, clean);
    }
    if let Some(ext_suffix) = p.strip_prefix("*.") {
        return norm_path.ends_with(&format!(".{}", ext_suffix));
    }
    let clean = p.trim_start_matches("./").trim_start_matches('/');
    if clean.contains('*') {
        return wildcard_match(clean, norm_path);
    }
    norm_path == clean
        || norm_path.starts_with(&format!("{}/", clean))
        || norm_path.ends_with(&format!("/{}", clean))
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Per-file tracking metadata recorded at export time in `.cosveil/shadow-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowFileRecord {
    /// Original repository relative POSIX path.
    pub original_path: String,
    /// Shadow workspace relative POSIX path.
    pub shadow_path: String,
    /// SHA-256 hex digest of the original file contents at export time (for conflict checks).
    pub original_sha256: String,
    /// SHA-256 hex digest of the exported shadow file contents at export time.
    pub shadow_sha256: String,
    /// True if file was treated as binary and copied verbatim.
    pub is_binary: bool,
    /// Dependencies exported as API skeletons are never writable through restore.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_skeleton: bool,
    /// Actual read-only attribute of the emitted skeleton; absent on ordinary files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_readonly: Option<bool>,
    /// Unix permission bits of the emitted skeleton, not its original implementation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_unix_mode: Option<u32>,
}

pub(crate) fn shadow_unix_mode(_metadata: &std::fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(_metadata.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

/// Baseline state for a single exported shadow workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowExportState {
    /// False for legacy and full-repository exports.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sliced: bool,
    /// Absent for full/legacy exports; Some(empty) is a known empty inventory.
    /// Excluded directories are recorded as roots, never traversed for this list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted_paths: Option<BTreeSet<String>>,
    /// Normalized display path of the exported shadow workspace.
    pub shadow_dir: String,
    /// Export anonymization level used.
    pub level: AnonymizationLevel,
    /// Resolved comment policy used during export.
    pub comment_policy: EffectiveCommentPolicy,
    /// Git commit SHA of the clean baseline commit inside the shadow workspace.
    pub baseline_commit: String,
    /// Git HEAD SHA of the original repo at export time (if original repo is a git repo).
    pub original_head: Option<String>,
    /// Unix timestamp (seconds) when export completed.
    pub exported_at_unix: u64,
    /// Exported file metadata keyed by original relative POSIX path.
    pub files_by_original: BTreeMap<String, ShadowFileRecord>,
    /// Reverse lookup index: shadow relative POSIX path -> original relative POSIX path.
    pub shadow_to_original: BTreeMap<String, String>,
}

impl ShadowExportState {
    pub fn new(
        shadow_dir: &Path,
        level: AnonymizationLevel,
        comment_policy: EffectiveCommentPolicy,
        baseline_commit: String,
        original_head: Option<String>,
        exported_at_unix: u64,
    ) -> Self {
        ShadowExportState {
            sliced: false,
            omitted_paths: None,
            shadow_dir: normalize_fs_key(shadow_dir),
            level,
            comment_policy,
            baseline_commit,
            original_head,
            exported_at_unix,
            files_by_original: BTreeMap::new(),
            shadow_to_original: BTreeMap::new(),
        }
    }

    pub fn record_file(&mut self, rec: ShadowFileRecord) {
        self.shadow_to_original
            .insert(rec.shadow_path.clone(), rec.original_path.clone());
        self.files_by_original
            .insert(rec.original_path.clone(), rec);
    }

    pub fn original_for_shadow(&self, shadow_rel_path: &str) -> Option<&str> {
        let key = normalize_rel_path(Path::new(shadow_rel_path));
        self.shadow_to_original.get(&key).map(|s| s.as_str())
    }
}

/// Store serialized to `<original-repo>/.cosveil/shadow-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowStateStore {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub latest_shadow: Option<String>,
    /// Tracked shadow exports keyed by `normalize_fs_key(shadow_dir)`.
    #[serde(default)]
    pub exports: BTreeMap<String, ShadowExportState>,
    /// Canonical path -> identity of the most recently approved directory. Local only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub handoffs: BTreeMap<String, String>,
}

impl Default for ShadowStateStore {
    fn default() -> Self {
        ShadowStateStore {
            schema_version: CONFIG_SCHEMA_VERSION,
            latest_shadow: None,
            exports: BTreeMap::new(),
            handoffs: BTreeMap::new(),
        }
    }
}

impl ShadowStateStore {
    /// Load `.cosveil/shadow-state.json` from `repo_root`, returning an empty store if missing.
    pub fn load_or_default(repo_root: &Path) -> Result<Self> {
        let path = shadow_state_path(repo_root);
        if !path.is_file() {
            return Ok(ShadowStateStore::default());
        }
        Self::load_from_path(&path)
    }

    /// Load `.cosveil/shadow-state.json`, returning an error if missing.
    pub fn load(repo_root: &Path) -> Result<Self> {
        let path = shadow_state_path(repo_root);
        if !path.is_file() {
            return Err(CosveilError::Config(format!(
                "missing shadow state file '{}'; run `cosveil export` first",
                path.display()
            )));
        }
        Self::load_from_path(&path)
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|e| CosveilError::io(path, e))?;
        serde_json::from_str(&raw).map_err(|e| {
            CosveilError::Config(format!(
                "failed to parse shadow state '{}': {}",
                path.display(),
                e
            ))
        })
    }

    /// Save `.cosveil/shadow-state.json` inside `repo_root`.
    pub fn save(&self, repo_root: &Path) -> Result<PathBuf> {
        let dir = cosveil_dir(repo_root);
        fs::create_dir_all(&dir).map_err(|e| CosveilError::io(&dir, e))?;
        let path = shadow_state_path(repo_root);
        let encoded = serde_json::to_string_pretty(self).map_err(|e| {
            CosveilError::Config(format!("failed to serialize shadow state: {}", e))
        })?;
        atomic_write(&path, encoded.as_bytes())?;
        Ok(path)
    }

    /// Insert or replace the baseline state for a shadow directory.
    pub fn upsert_export(&mut self, state: ShadowExportState) {
        let key = state.shadow_dir.clone();
        self.latest_shadow = Some(key.clone());
        self.exports.insert(key, state);
    }

    /// Look up export baseline state for a shadow directory path.
    pub fn find_for_shadow(&self, shadow_dir: &Path) -> Option<&ShadowExportState> {
        let key = normalize_fs_key(shadow_dir);
        if let Some(found) = self.exports.get(&key) {
            return Some(found);
        }
        // Fallback match comparing normalized raw string if path was deleted/moved.
        let raw_key = shadow_dir
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_owned();
        self.exports.values().find(|s| {
            if cfg!(windows) {
                s.shadow_dir.eq_ignore_ascii_case(&raw_key)
            } else {
                s.shadow_dir == raw_key
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_reserved() -> BTreeSet<String> {
        ["string", "class", "func", "package", "map", "service"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn config_roundtrip_toml() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.default_level = AnonymizationLevel::L3;
        cfg.comment_policy = CommentPolicy::Strip;
        cfg.stem_glossary
            .insert("payroll".to_string(), "velrik".to_string());
        cfg.stem_glossary
            .insert("subsidiary".to_string(), "torvek".to_string());
        cfg.protected_words.insert("spring".to_string());
        cfg.protected_imports.insert("com.vendor.sdk".to_string());
        cfg.force_anonymize_stems.insert("acme".to_string());

        cfg.validate(&sample_reserved()).unwrap();

        let saved_path = cfg.save(dir.path()).unwrap();
        assert!(saved_path.is_file());

        let loaded = Config::load(dir.path()).unwrap();
        assert_eq!(cfg, loaded);
    }

    #[test]
    fn config_rejects_duplicate_glossary_targets() {
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("payroll".to_string(), "xeno".to_string());
        cfg.stem_glossary
            .insert("ledger".to_string(), "xeno".to_string());

        let err = cfg.validate(&sample_reserved()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("duplicate"), "unexpected error: {}", msg);
    }

    #[test]
    fn config_rejects_reserved_or_protected_glossary_target() {
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("payroll".to_string(), "string".to_string());

        let err = cfg.validate(&sample_reserved()).unwrap_err();
        assert!(err.to_string().contains("reserved"));

        let mut cfg2 = Config::default();
        cfg2.protected_words.insert("mycustom".to_string());
        cfg2.stem_glossary
            .insert("payroll".to_string(), "mycustom".to_string());
        let err2 = cfg2.validate(&sample_reserved()).unwrap_err();
        assert!(err2.to_string().contains("protected_words"));
    }

    #[test]
    fn config_rejects_plural_and_cross_collisions() {
        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("payroll".to_string(), "velrik".to_string());
        cfg.stem_glossary
            .insert("ledger".to_string(), "velriks".to_string());
        assert!(cfg.validate(&sample_reserved()).is_err());

        let mut cfg2 = Config::default();
        cfg2.stem_glossary
            .insert("payroll".to_string(), "ledger".to_string());
        cfg2.stem_glossary
            .insert("ledger".to_string(), "torvek".to_string());
        assert!(cfg2.validate(&sample_reserved()).is_err());
    }

    #[test]
    fn config_ignore_patterns_cover_git_cosveil_and_globs() {
        let cfg = Config::default();
        assert!(cfg.should_ignore(Path::new(".git/config")));
        assert!(cfg.should_ignore(Path::new(".cosveil/vault.json")));
        assert!(cfg.should_ignore(Path::new("target/classes/App.class")));
        assert!(cfg.should_ignore(Path::new("sub/module/Foo.class")));
        assert!(!cfg.should_ignore(Path::new("src/main/java/App.java")));
    }

    #[test]
    fn shadow_state_store_roundtrip_and_lookup() {
        let repo_dir = TempDir::new().unwrap();
        let shadow_dir = TempDir::new().unwrap();

        let mut state = ShadowExportState::new(
            shadow_dir.path(),
            AnonymizationLevel::L2,
            EffectiveCommentPolicy::RedactNonAscii,
            "abc123def456".to_string(),
            Some("deadbeef".to_string()),
            1700000000,
        );
        state.record_file(ShadowFileRecord {
            original_path: "src/main/java/com/acme/Payroll.java".to_string(),
            shadow_path: "src/main/java/com/velrik/Torvek.java".to_string(),
            original_sha256: "1111".to_string(),
            shadow_sha256: "2222".to_string(),
            is_binary: false,
            is_skeleton: false,
            shadow_readonly: None,
            shadow_unix_mode: None,
        });

        let mut store = ShadowStateStore::default();
        store.upsert_export(state.clone());
        store.save(repo_dir.path()).unwrap();

        let loaded = ShadowStateStore::load(repo_dir.path()).unwrap();
        let found = loaded.find_for_shadow(shadow_dir.path()).unwrap();
        assert_eq!(found, &state);
        assert_eq!(
            found.original_for_shadow("src\\main\\java\\com\\velrik\\Torvek.java"),
            Some("src/main/java/com/acme/Payroll.java")
        );
    }
}
