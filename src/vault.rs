//! Bijective, deterministic mapping vault persisted to `.cosveil/vault.json`.
//!
//! Core invariants enforced by this module:
//! 1. **Strict 1-to-1 Bijectivity**: Every namespace (`l1_tokens`, `stems`, `l3_symbols`,
//!    `paths`, `packages`) maintains exact `forward` and `reverse` maps where
//!    `forward.len() == reverse.len()` and `reverse[forward[k]] == k`.
//! 2. **Determinism**: Given the same `seed_hex`, assigning an L1 placeholder, fake stem, or
//!    L3 symbol uses HMAC-SHA256 keyed on `seed_hex`, producing identical mappings across runs
//!    and independent of scan order (when no collision probe is triggered).
//! 3. **Zero Collision**: Generated fake stems never collide with existing repository tokens,
//!    already-mapped stems, plural variants, English dictionary words, or Java/Go stdlib/keywords.
//! 4. **Go Visibility Safety**: L3 symbols preserve ASCII first-letter casing (uppercase for
//!    exported symbols, lowercase for unexported symbols).
//! 5. **Zero Leakage**: `.cosveil/vault.json` lives strictly in the original repository and is
//!    never copied into any shadow workspace.

mod envelope;
mod external;
mod storage;
pub(crate) use external::{OPEN_ENV, SEAL_ENV};
pub(crate) use storage::{change_lock, status as storage_status, LockAction, DEFAULT_ENV};

use crate::config::{is_valid_stem_identifier, vault_path};
use crate::types::{CosveilError, L1Category, LanguageKind, Result, StemEntry};
use hmac::{Hmac, Mac};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

type HmacSha256 = Hmac<Sha256>;

/// Regex matching any literal value shaped like a CoSVeil L1 placeholder
/// (used by [`Vault::register_repo_text_l1_guards`] to avoid placeholder collisions).
static RE_L1_PLACEHOLDER_SHAPES: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)\b(?:COSVEIL_(?:SECRET|AWSKEY|JWT|PRIVKEY|PASS)_\d+|(?:198\.51\.100|203\.0\.113|192\.0\.2)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|svc-\d+\.example\.test|user\d+@example\.invalid)\b|/workspace/masked_path_\d+",
    )
    .unwrap()
});

/// Current serialization schema version for `.cosveil/vault.json`.
pub const VAULT_SCHEMA_VERSION: u32 = 1;

/// Syllable tables for deterministic overflow fake-stem synthesis when the curated pool is full.
/// Every generated stem ends in a safe consonant (`k`, `r`, `n`, `l`, `m`, `v`, `t`, `d`) so
/// regular `+s` pluralization is unambiguous and never collides with standard English words.
const SYNTH_ONSETS: &[&str] = &[
    "br", "cr", "dr", "fr", "gr", "kr", "pr", "tr", "vr", "zr", "bl", "cl", "fl", "gl", "kl",
    "pl", "sl", "vl", "zl", "ch", "sh", "th", "zh", "b", "d", "f", "g", "h", "k", "l", "m", "n",
    "p", "q", "r", "t", "v", "w", "x", "z",
];
const SYNTH_VOWELS: &[&str] = &["a", "e", "i", "o", "u"];
const SYNTH_MIDDLES: &[&str] = &[
    "lv", "rv", "nv", "mv", "lk", "rk", "nk", "mk", "dr", "tr", "kr", "pr", "vr", "zr", "nd",
    "nt", "lt", "rt", "lm", "rm",
];
const SYNTH_CODAS: &[&str] = &["k", "r", "n", "l", "m", "v", "t", "d"];

/// Strictly 1-to-1 bijective string map enforcing injectivity and surjectivity on every insert.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BijectiveMap {
    pub forward: BTreeMap<String, String>,
    pub reverse: BTreeMap<String, String>,
}

impl BijectiveMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.forward.len()
    }

    pub fn is_empty(&self) -> bool {
        self.forward.is_empty()
    }

    pub fn get_forward(&self, original: &str) -> Option<&str> {
        self.forward.get(original).map(|s| s.as_str())
    }

    pub fn get_reverse(&self, fake: &str) -> Option<&str> {
        self.reverse.get(fake).map(|s| s.as_str())
    }

    pub fn contains_original(&self, original: &str) -> bool {
        self.forward.contains_key(original)
    }

    pub fn contains_fake(&self, fake: &str) -> bool {
        self.reverse.contains_key(fake)
    }

    /// Insert `original <-> fake` enforcing strict bijectivity.
    ///
    /// - Re-inserting an identical `(original, fake)` pair is idempotent (`Ok(())`).
    /// - Mapping `original` to a different `fake`, or mapping a different `original` to an
    ///   already-used `fake`, returns `Err(CosveilError::VaultCollision)`.
    pub fn insert_strict(
        &mut self,
        namespace: &str,
        original: String,
        fake: String,
    ) -> Result<()> {
        if original.is_empty() || fake.is_empty() {
            return Err(CosveilError::VaultCollision {
                namespace: namespace.to_string(),
                original,
                fake,
                reason: "original and fake values must be non-empty".to_string(),
            });
        }

        if let Some(existing_fake) = self.forward.get(&original) {
            if existing_fake == &fake {
                return Ok(());
            }
            return Err(CosveilError::VaultCollision {
                namespace: namespace.to_string(),
                original,
                fake,
                reason: format!("original is already mapped to '{}'", existing_fake),
            });
        }

        if let Some(existing_orig) = self.reverse.get(&fake) {
            if existing_orig == &original {
                return Ok(());
            }
            return Err(CosveilError::VaultCollision {
                namespace: namespace.to_string(),
                original,
                fake,
                reason: format!("fake target is already claimed by '{}'", existing_orig),
            });
        }

        self.forward.insert(original.clone(), fake.clone());
        self.reverse.insert(fake, original);
        Ok(())
    }

    /// Verify strict 1-to-1 bijectivity across `forward` and `reverse`.
    pub fn verify_bijective(&self, namespace: &str) -> Result<()> {
        if self.forward.len() != self.reverse.len() {
            return Err(CosveilError::Vault(format!(
                "namespace '{}' is not bijective: forward len {} != reverse len {}",
                namespace,
                self.forward.len(),
                self.reverse.len()
            )));
        }
        for (orig, fake) in &self.forward {
            match self.reverse.get(fake) {
                Some(back) if back == orig => {}
                Some(other) => {
                    return Err(CosveilError::Vault(format!(
                        "namespace '{}' broken inverse: '{}' -> '{}' -> '{}'",
                        namespace, orig, fake, other
                    )));
                }
                None => {
                    return Err(CosveilError::Vault(format!(
                        "namespace '{}' missing reverse entry for '{}' -> '{}'",
                        namespace, orig, fake
                    )));
                }
            }
        }
        for (fake, orig) in &self.reverse {
            match self.forward.get(orig) {
                Some(fwd) if fwd == fake => {}
                _ => {
                    return Err(CosveilError::Vault(format!(
                        "namespace '{}' dangling reverse entry '{}' -> '{}'",
                        namespace, fake, orig
                    )));
                }
            }
        }
        Ok(())
    }

    /// Return `(original, fake)` pairs ordered by descending `original.len()`, then lexicographically.
    /// Ideal for deterministic longest-match replacement without partial-prefix corruption.
    pub fn longest_forward_pairs(&self) -> Vec<(&str, &str)> {
        let mut pairs: Vec<(&str, &str)> = self
            .forward
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
        pairs
    }

    /// Return `(fake, original)` pairs ordered by descending `fake.len()`, then lexicographically.
    pub fn longest_reverse_pairs(&self) -> Vec<(&str, &str)> {
        let mut pairs: Vec<(&str, &str)> = self
            .reverse
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
        pairs
    }
}

/// A compact forward index for the last L3 export. An alias retained for restoring
/// an older shadow is not evidence that it was emitted in the current shadow.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EmittedAliases {
    pub(crate) shadow: String,
    java: BTreeSet<String>,
    go: BTreeSet<String>,
    #[serde(default)]
    python: BTreeSet<String>,
}

impl EmittedAliases {
    pub(crate) fn observe(&mut self, kind: LanguageKind, text: &str) {
        let set = match kind {
            LanguageKind::Java | LanguageKind::Xml => &mut self.java,
            LanguageKind::Go => &mut self.go,
            LanguageKind::Python => &mut self.python,
            _ => return,
        };
        set.extend(l3_occurrences(text).map(|m| m.as_str().to_owned()));
    }

    pub(crate) fn contains(&self, kind: LanguageKind, fake: &str) -> bool {
        match kind {
            LanguageKind::Java => self.java.contains(fake),
            LanguageKind::Go => self.go.contains(fake),
            LanguageKind::Python => self.python.contains(fake),
            LanguageKind::Sql => false, // SQL columns use stems, not Java/Go members.
            _ => self.java.contains(fake) || self.go.contains(fake) || self.python.contains(fake),
        }
    }
}

/// Recognize private payloads in arbitrary prose or decoded file content, without
/// requiring the entire input to be valid JSON (a fenced/pasted vault is still private).
pub(crate) fn contains_private_metadata(text: &str) -> bool {
    fn matches(has: impl Fn(&str) -> bool) -> bool {
        has("cosveil_vault_encrypted")
            || (has("seed_hex") && has("l1_tokens") && (has("stem_entries") || has("stems")))
            || (has("baseline_commit") && has("files_by_original") && has("shadow_to_original"))
            || (has("schema_version") && has("latest_shadow") && has("exports"))
    }
    if !text.contains('"') {
        return false;
    }
    // The canonical writer always emits these ASCII names. A pasted JSON
    // object may also represent a key using a Unicode escape.
    if matches(|key| {
        text.match_indices(key).any(|(at, _)| {
            at > 0
                && text.as_bytes()[at - 1] == b'"'
                && text[at + key.len()..]
                    .strip_prefix('"')
                    .map_or(false, |tail| tail.trim_start().starts_with(':'))
        })
    }) {
        return true;
    }
    if !text.contains("\\u") {
        return false;
    }
    static KEY: once_cell::sync::Lazy<regex::Regex> =
        once_cell::sync::Lazy::new(|| regex::Regex::new(r#"("(?:\\.|[^"\\\r\n])*")\s*:"#).unwrap());
    let keys: BTreeSet<String> = KEY
        .captures_iter(text)
        .filter_map(|cap| serde_json::from_str::<String>(&cap[1]).ok())
        .collect();
    matches(|key| keys.contains(key))
}

/// Complete bijective anonymization vault persisted to `.cosveil/vault.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    /// Storage policy only; neither the envelope nor a passphrase is part of a mapping.
    #[serde(skip)]
    storage: storage::Storage,
    pub schema_version: u32,
    /// 32-byte hex-encoded HMAC seed making all generated mappings deterministic.
    pub seed_hex: String,
    /// Level 1 sensitive values <-> safe deterministic placeholders.
    pub l1_tokens: BijectiveMap,
    /// Metadata tagging each L1 placeholder with its [`L1Category`].
    #[serde(default)]
    pub l1_categories: BTreeMap<String, L1Category>,
    /// Level 2 canonical lowercase singular business stems <-> canonical fake stems.
    pub stems: BijectiveMap,
    /// Detailed stem metadata (including plural forms and pinned flag), keyed by original stem.
    #[serde(default)]
    pub stem_entries: BTreeMap<String, StemEntry>,
    /// All lowercase tokens observed in the original repository to block fake-vs-repo collisions.
    #[serde(default)]
    pub reserved_repo_tokens: BTreeSet<String>,
    /// Trusted repository discovery, not an allowlist supplied by the handoff artifact.
    #[serde(default)]
    pub dependency_words: BTreeSet<String>,
    /// Original-side ownership can make audit stricter, never more permissive.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub go_internal_prefixes: BTreeSet<String>,
    /// In-memory forward policy only. Historical reverse mappings remain available to restore.
    #[serde(skip)]
    pub(crate) forward_protected: BTreeSet<String>,
    /// Observed literal L1-like values (e.g., TEST-NET IPs, `.example.test` domains,
    /// `@example.invalid` emails, `COSVEIL_*` tokens, `/workspace/masked_path_*`) present in
    /// the original repository so newly allocated L1 placeholders never collide with real code.
    #[serde(default)]
    pub reserved_l1_values: BTreeSet<String>,
    /// Level 3 internal/private symbol names <-> obfuscated symbols (visibility-preserving).
    pub l3_symbols: BijectiveMap,
    /// Historical definition names, separated by role/case. A local, a Java type and
    /// a Go function may share an original spelling; their reverse tokens never do.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub l3_definitions: BTreeMap<String, BijectiveMap>,
    /// Protoc erases case boundaries: mapped label -> mapped enum name -> original label.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) java_case_labels: BTreeMap<String, BTreeMap<String, String>>,
    /// Only the most recently emitted L3 spellings are valid forward prompt aliases.
    /// Historical bijections above remain available for reverse translation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) prompt_l3: Option<EmittedAliases>,
    /// Original relative POSIX paths <-> shadow relative POSIX paths.
    pub paths: BijectiveMap,
    /// Original package/module paths <-> shadow package/module paths.
    pub packages: BijectiveMap,
}

impl Vault {
    /// Create a new empty vault with an explicit deterministic seed string (hashed to 32 bytes).
    pub fn new_deterministic(seed_material: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"cosveil-vault-seed-v1:");
        hasher.update(seed_material.as_bytes());
        let seed_hex = hex::encode(hasher.finalize());
        Self::from_seed_hex(seed_hex)
    }

    /// Create a new empty vault using a freshly mixed local entropy seed (100% offline).
    pub fn new_fresh(repo_root: &Path) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"cosveil-fresh-seed-v1:");
        hasher.update(repo_root.to_string_lossy().as_bytes());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        hasher.update(&nanos.to_le_bytes());
        hasher.update(&std::process::id().to_le_bytes());
        let stack_addr = (&hasher as *const Sha256) as usize;
        hasher.update(&stack_addr.to_le_bytes());
        let seed_hex = hex::encode(hasher.finalize());
        Self::from_seed_hex(seed_hex)
    }

    fn from_seed_hex(seed_hex: String) -> Self {
        Vault {
            storage: storage::Storage::default(),
            schema_version: VAULT_SCHEMA_VERSION,
            seed_hex,
            l1_tokens: BijectiveMap::new(),
            l1_categories: BTreeMap::new(),
            stems: BijectiveMap::new(),
            stem_entries: BTreeMap::new(),
            reserved_repo_tokens: BTreeSet::new(),
            dependency_words: BTreeSet::new(),
            go_internal_prefixes: BTreeSet::new(),
            forward_protected: BTreeSet::new(),
            reserved_l1_values: BTreeSet::new(),
            l3_symbols: BijectiveMap::new(),
            l3_definitions: BTreeMap::new(),
            java_case_labels: BTreeMap::new(),
            prompt_l3: None,
            paths: BijectiveMap::new(),
            packages: BijectiveMap::new(),
        }
    }

    /// Load and integrity-verify `.cosveil/vault.json` from `repo_root`.
    pub fn load(repo_root: &Path) -> Result<Self> {
        let path = vault_path(repo_root);
        if !path.is_file() {
            return Err(CosveilError::NotInitialized(repo_root.to_path_buf()));
        }
        storage::load(&path)
    }

    /// Load a caller-selected vault without following symlinks or reparse points.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        crate::output::reject_links(path)?;
        storage::load(path)
    }

    pub(crate) fn reset_existing(repo_root: &Path) -> Result<Self> {
        let mut vault = Self::new_fresh(repo_root);
        vault.storage = storage::authenticate_reset(&vault_path(repo_root))?;
        Ok(vault)
    }

    /// Deserialize and integrity-verify a vault from a JSON string.
    pub fn from_json_str(raw: &str) -> Result<Self> {
        let vault: Vault = serde_json::from_str(raw)
            .map_err(|e| CosveilError::Vault(format!("failed to parse vault JSON: {}", e)))?;
        vault.verify_integrity()?;
        Ok(vault)
    }

    /// Serialize vault to pretty JSON after verifying full integrity.
    pub fn to_json_pretty(&self) -> Result<String> {
        self.verify_integrity()?;
        serde_json::to_string_pretty(self)
            .map_err(|e| CosveilError::Vault(format!("failed to serialize vault JSON: {}", e)))
    }

    /// Integrity-verify and save `.cosveil/vault.json` inside `repo_root`.
    pub fn save(&self, repo_root: &Path) -> Result<PathBuf> {
        let path = vault_path(repo_root);
        self.save_to_path(&path)?;
        Ok(path)
    }

    /// Integrity-verify and save vault to an explicit path.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        storage::save_then(self, path, false, || Ok(()))
    }

    /// Keep the previous bytes until the caller's corresponding output is published.
    pub(crate) fn save_and_publish<T>(
        &self,
        repo: &Path,
        require_existing: bool,
        publish: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        storage::save_then(self, &vault_path(repo), require_existing, publish)
    }

    pub(crate) fn check_write_provider(&self) -> Result<()> {
        self.storage.check_write_provider()
    }

    /// Verify all structural and bijectivity invariants of the vault.
    pub fn verify_integrity(&self) -> Result<()> {
        if self.schema_version != VAULT_SCHEMA_VERSION {
            return Err(CosveilError::Vault(format!(
                "unsupported vault schema_version {} (expected {})",
                self.schema_version, VAULT_SCHEMA_VERSION
            )));
        }
        if self.seed_hex.len() < 16 {
            return Err(CosveilError::Vault(
                "vault seed_hex is missing or too short".to_string(),
            ));
        }

        self.l1_tokens.verify_bijective("l1_tokens")?;
        self.stems.verify_bijective("stems")?;
        self.l3_symbols.verify_bijective("l3_symbols")?;
        let label = |s: &str| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        };
        for (mapped, enums) in &self.java_case_labels {
            if !label(mapped) || enums.is_empty() || enums.iter().any(|(en, orig)| {
                !en.ends_with("Case") || !en.bytes().all(|b| b.is_ascii_alphanumeric()) || !label(orig)
            }) {
                return Err(CosveilError::Vault("invalid generated Java case label".into()));
            }
        }
        for (prefix, names) in &self.l3_definitions {
            names.verify_bijective("l3_definitions")?;
            if !DEFINITION_PREFIXES.contains(&prefix.as_str())
                || names.reverse.keys().any(|fake| {
                    l3_prefix(fake) != Some(prefix.as_str()) || self.l3_symbols.contains_fake(fake)
                })
            {
                return Err(CosveilError::Vault("invalid L3 definition namespace".into()));
            }
        }
        self.paths.verify_bijective("paths")?;
        self.packages.verify_bijective("packages")?;

        if self.stem_entries.len() != self.stems.len() {
            return Err(CosveilError::Vault(format!(
                "stem_entries len {} != stems len {}",
                self.stem_entries.len(),
                self.stems.len()
            )));
        }

        let mut seen_fake_plurals: BTreeMap<&str, &str> = BTreeMap::new();
        for (orig, entry) in &self.stem_entries {
            if orig != &entry.original {
                return Err(CosveilError::Vault(format!(
                    "stem_entries key '{}' != entry.original '{}'",
                    orig, entry.original
                )));
            }
            match self.stems.get_forward(orig) {
                Some(f) if f == entry.fake => {}
                other => {
                    return Err(CosveilError::Vault(format!(
                        "stem_entries '{}' has fake '{}' but stems map has {:?}",
                        orig, entry.fake, other
                    )));
                }
            }
            if let Some(prev) = seen_fake_plurals.insert(entry.fake_plural.as_str(), orig.as_str())
            {
                return Err(CosveilError::Vault(format!(
                    "fake plural collision '{}' between '{}' and '{}'",
                    entry.fake_plural, prev, orig
                )));
            }
        }

        // Ensure no fake stem equals another stem's fake plural.
        for (fake, orig) in &self.stems.reverse {
            if let Some(plural_owner) = seen_fake_plurals.get(fake.as_str()) {
                if *plural_owner != orig.as_str() {
                    return Err(CosveilError::Vault(format!(
                        "fake stem '{}' for '{}' collides with plural form of '{}'",
                        fake, orig, plural_owner
                    )));
                }
            }
        }

        Ok(())
    }

    /// Record existing repository tokens (lowercase) so fake stem assignment never collides
    /// with pre-existing identifiers in the codebase.
    pub fn register_repo_tokens<I, S>(&mut self, tokens: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for tok in tokens {
            let norm = tok.as_ref().trim().to_ascii_lowercase();
            if !norm.is_empty() {
                self.reserved_repo_tokens.insert(norm);
            }
        }
    }

    /// Record literal L1-like values (e.g., RFC 5737 TEST-NET IPs, `.example.test` domains,
    /// `@example.invalid` emails, `COSVEIL_*` strings, `/workspace/masked_path_*`) already
    /// present in the original repository so newly allocated L1 placeholders never collide.
    pub fn register_repo_literals_guard<I, S>(&mut self, literals: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for lit in literals {
            let trimmed = lit.as_ref().trim();
            if !trimmed.is_empty() {
                self.reserved_l1_values.insert(trimmed.to_ascii_lowercase());
            }
        }
    }

    /// Scan raw source text for any literal occurrences shaped like CoSVeil L1 placeholders
    /// and register them in `reserved_l1_values`.
    pub fn register_repo_text_l1_guards(&mut self, text: &str) {
        for m in RE_L1_PLACEHOLDER_SHAPES.find_iter(text) {
            self.reserved_l1_values
                .insert(m.as_str().to_ascii_lowercase());
        }
    }

    /// Scan raw original-source text for any literal occurrence of an **already-active**
    /// L1 placeholder in `self.l1_tokens.reverse`.
    ///
    /// Returns deduplicated `(placeholder, original_secret)` pairs ordered by longest
    /// placeholder first. Callers should run this on original source files prior to L1 masking
    /// on every export (including incremental exports) to prevent a pre-existing or newly added
    /// documentation literal (e.g. `198.51.100.x`) from silently colliding with an active
    /// placeholder and being reverse-mapped into a real secret during restore.
    pub fn find_colliding_l1_placeholders(&self, text: &str) -> Vec<(String, String)> {
        if self.l1_tokens.is_empty() || text.is_empty() {
            return Vec::new();
        }
        let mut hits: Vec<(String, String)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();

        for (placeholder, original) in self.l1_tokens.longest_reverse_pairs() {
            if placeholder.is_empty() || seen.contains(placeholder) {
                continue;
            }
            let cat = self.l1_categories.get(placeholder).copied();
            if contains_l1_placeholder_at_boundary(text, placeholder, cat) {
                seen.insert(placeholder.to_string());
                hits.push((placeholder.to_string(), original.to_string()));
            }
        }
        hits
    }

    fn is_l1_candidate_reserved(&self, candidate: &str) -> bool {
        let lower = candidate.to_ascii_lowercase();
        self.reserved_l1_values.contains(&lower) || self.reserved_repo_tokens.contains(&lower)
    }

    /// Compute a deterministic 64-bit HMAC-SHA256 digest for `(domain, input, nonce)`.
    fn hmac_u64(&self, domain: &str, input: &str, nonce: u32) -> u64 {
        let key_bytes = hex::decode(&self.seed_hex).unwrap_or_else(|_| self.seed_hex.as_bytes().to_vec());
        let mut mac = HmacSha256::new_from_slice(&key_bytes)
            .expect("HMAC accepts keys of any length");
        mac.update(domain.as_bytes());
        mac.update(b"\x00");
        mac.update(input.as_bytes());
        mac.update(b"\x00");
        mac.update(&nonce.to_le_bytes());
        let digest = mac.finalize().into_bytes();
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&digest[..8]);
        u64::from_le_bytes(arr)
    }

    /// Deterministically obtain or allocate a reversible L1 placeholder for `original`.
    pub fn get_or_create_l1(&mut self, category: L1Category, original: &str) -> Result<String> {
        if original.is_empty() {
            return Err(CosveilError::Vault(
                "cannot mask empty L1 token".to_string(),
            ));
        }
        if let Some(existing) = self.l1_tokens.get_forward(original) {
            return Ok(existing.to_string());
        }

        let domain = format!("l1:{:?}", category);
        for nonce in 0u32..100_000 {
            let h = self.hmac_u64(&domain, original, nonce);
            let candidate = format_l1_candidate(category, h);
            if !self.l1_tokens.contains_fake(&candidate)
                && !self.l1_tokens.contains_original(&candidate)
                && !self.is_l1_candidate_reserved(&candidate)
            {
                self.l1_tokens
                    .insert_strict("l1_tokens", original.to_string(), candidate.clone())?;
                self.l1_categories.insert(candidate.clone(), category);
                return Ok(candidate);
            }
        }

        Err(CosveilError::Vault(format!(
            "exhausted L1 candidate space for category {:?}",
            category
        )))
    }

    /// Register a user-pinned stem mapping from `.cosveil/config.toml`, enforcing strict
    /// collision checks against forbidden words and existing mappings.
    pub fn register_pinned_stem(
        &mut self,
        original_singular: &str,
        fake_singular: &str,
        observed_plural: Option<&str>,
        forbidden_fakes: &BTreeSet<String>,
    ) -> Result<StemEntry> {
        let orig = original_singular.trim().to_ascii_lowercase();
        let fake = fake_singular.trim().to_ascii_lowercase();

        if !is_valid_stem_identifier(&fake) {
            return Err(CosveilError::VaultCollision {
                namespace: "stems".to_string(),
                original: orig,
                fake,
                reason: "pinned fake stem is not a valid lowercase ASCII identifier".to_string(),
            });
        }

        if let Some(existing) = self.stem_entries.get(&orig) {
            if existing.fake == fake {
                let mut updated = existing.clone();
                updated.pinned = true;
                if updated.original_plural.is_none() {
                    if let Some(pl) = observed_plural {
                        updated.original_plural = Some(pl.trim().to_ascii_lowercase());
                    }
                }
                self.stem_entries.insert(orig, updated.clone());
                return Ok(updated);
            }
            return Err(CosveilError::VaultCollision {
                namespace: "stems".to_string(),
                original: orig,
                fake,
                reason: format!("original stem is already mapped to '{}'", existing.fake),
            });
        }

        let fake_plural = format!("{}s", fake);

        if forbidden_fakes.contains(&fake) || forbidden_fakes.contains(&fake_plural) {
            return Err(CosveilError::VaultCollision {
                namespace: "stems".to_string(),
                original: orig,
                fake,
                reason: "pinned fake stem collides with protected/reserved vocabulary".to_string(),
            });
        }

        if self.is_fake_plural_claimed(&fake) || self.stems.contains_fake(&fake_plural) {
            return Err(CosveilError::VaultCollision {
                namespace: "stems".to_string(),
                original: orig,
                fake,
                reason: "pinned fake stem collides with an existing fake plural form".to_string(),
            });
        }

        self.stems
            .insert_strict("stems", orig.clone(), fake.clone())?;

        let entry = StemEntry {
            original: orig.clone(),
            fake,
            original_plural: observed_plural.map(|s| s.trim().to_ascii_lowercase()),
            fake_plural,
            pinned: true,
        };
        self.stem_entries.insert(orig, entry.clone());
        Ok(entry)
    }

    /// Deterministically obtain or allocate a collision-free fake stem for `original_singular`.
    pub fn get_or_create_stem(
        &mut self,
        original_singular: &str,
        observed_plural: Option<&str>,
        candidate_pool: &[&str],
        forbidden_fakes: &BTreeSet<String>,
    ) -> Result<StemEntry> {
        let orig = original_singular.trim().to_ascii_lowercase();
        if orig.is_empty() {
            return Err(CosveilError::Vault(
                "cannot register an empty business stem".to_string(),
            ));
        }

        if let Some(existing) = self.stem_entries.get_mut(&orig) {
            if existing.original_plural.is_none() {
                if let Some(pl) = observed_plural {
                    let pl_norm = pl.trim().to_ascii_lowercase();
                    if !pl_norm.is_empty() && pl_norm != orig {
                        existing.original_plural = Some(pl_norm);
                    }
                }
            }
            return Ok(existing.clone());
        }

        let chosen_fake = self.pick_collision_free_fake_stem(&orig, candidate_pool, forbidden_fakes)?;
        let fake_plural = format!("{}s", chosen_fake);

        self.stems
            .insert_strict("stems", orig.clone(), chosen_fake.clone())?;

        let entry = StemEntry {
            original: orig.clone(),
            fake: chosen_fake,
            original_plural: observed_plural
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|p| !p.is_empty() && p != &orig),
            fake_plural,
            pinned: false,
        };
        self.stem_entries.insert(orig, entry.clone());
        Ok(entry)
    }

    fn pick_collision_free_fake_stem(
        &self,
        orig: &str,
        candidate_pool: &[&str],
        forbidden_fakes: &BTreeSet<String>,
    ) -> Result<String> {
        if !candidate_pool.is_empty() {
            let start = (self.hmac_u64("stem-pool", orig, 0) as usize) % candidate_pool.len();
            for offset in 0..candidate_pool.len() {
                let cand = candidate_pool[(start + offset) % candidate_pool.len()]
                    .trim()
                    .to_ascii_lowercase();
                if self.is_candidate_fake_safe(&cand, forbidden_fakes) {
                    return Ok(cand);
                }
            }
        }

        // Deterministic synthetic pronounceable pseudoword fallback when curated pool is exhausted.
        for nonce in 0u32..200_000 {
            let h = self.hmac_u64("stem-synth", orig, nonce);
            let cand = synthesize_pronounceable_stem(h);
            if self.is_candidate_fake_safe(&cand, forbidden_fakes) {
                return Ok(cand);
            }
        }

        Err(CosveilError::Vault(format!(
            "unable to allocate collision-free fake stem for '{}'",
            orig
        )))
    }

    fn is_candidate_fake_safe(&self, cand: &str, forbidden_fakes: &BTreeSet<String>) -> bool {
        if !is_valid_stem_identifier(cand) {
            return false;
        }
        // Avoid trailing 's' so regular +s pluralization is unambiguous during reverse-mapping.
        if cand.ends_with('s') {
            return false;
        }
        let plural = format!("{}s", cand);
        if self.stems.contains_fake(cand)
            || self.stems.contains_original(cand)
            || self.stems.contains_fake(&plural)
            || self.stems.contains_original(&plural)
            || self.is_fake_plural_claimed(cand)
            || self.is_fake_plural_claimed(&plural)
        {
            return false;
        }
        if self.reserved_repo_tokens.contains(cand) || self.reserved_repo_tokens.contains(&plural) {
            return false;
        }
        if forbidden_fakes.contains(cand) || forbidden_fakes.contains(&plural) {
            return false;
        }
        true
    }

    fn is_fake_plural_claimed(&self, token: &str) -> bool {
        self.stem_entries.values().any(|e| e.fake_plural == token)
    }

    /// Look up a lowercase fake token (singular OR regular plural) back to its [`StemEntry`].
    /// Returns `Some((entry, is_plural))`.
    pub fn reverse_lookup_stem(&self, fake_lower: &str) -> Option<(&StemEntry, bool)> {
        if let Some(orig) = self.stems.get_reverse(fake_lower) {
            if let Some(entry) = self.stem_entries.get(orig) {
                return Some((entry, false));
            }
        }
        if let Some(base) = fake_lower.strip_suffix('s') {
            if let Some(orig) = self.stems.get_reverse(base) {
                if let Some(entry) = self.stem_entries.get(orig) {
                    if entry.fake_plural == fake_lower {
                        return Some((entry, true));
                    }
                }
            }
        }
        None
    }

    /// Record an observed plural form for an existing stem entry.
    pub fn record_original_plural(&mut self, original_singular: &str, plural: &str) {
        let orig = original_singular.trim().to_ascii_lowercase();
        let pl = plural.trim().to_ascii_lowercase();
        if pl.is_empty() || pl == orig {
            return;
        }
        if let Some(entry) = self.stem_entries.get_mut(&orig) {
            if entry.original_plural.is_none() {
                entry.original_plural = Some(pl);
            }
        }
    }

    /// Deterministically obtain or allocate an L3 obfuscated symbol name.
    ///
    /// Preserves ASCII first-letter casing (`is_exported_upper == true` -> `CvSymNNNN`,
    /// `is_exported_upper == false` -> `cvSymNNNN`) to uphold Go visibility invariants.
    pub fn get_or_create_l3_symbol(
        &mut self,
        original_ident: &str,
        is_exported_upper: bool,
        forbidden_fakes: &BTreeSet<String>,
    ) -> Result<String> {
        if original_ident.is_empty() {
            return Err(CosveilError::Vault(
                "cannot obfuscate empty L3 symbol".to_string(),
            ));
        }
        if let Some(existing) = self.l3_symbols.get_forward(original_ident) {
            return Ok(existing.to_string());
        }

        let prefix = if is_exported_upper { "CvSym" } else { "cvSym" };
        for nonce in 0u32..100_000 {
            let h = self.hmac_u64("l3-symbol", original_ident, nonce);
            let num = (h % 900_000) + 100_000;
            let candidate = format!("{}{:06}", prefix, num);
            let cand_lower = candidate.to_ascii_lowercase();
            if !self.l3_symbols.contains_fake(&candidate)
                && !self.l3_symbols.contains_original(&candidate)
                && !self.reserved_repo_tokens.contains(&cand_lower)
                && !forbidden_fakes.contains(&cand_lower)
            {
                self.l3_symbols.insert_strict(
                    "l3_symbols",
                    original_ident.to_string(),
                    candidate.clone(),
                )?;
                return Ok(candidate);
            }
        }

        Err(CosveilError::Vault(format!(
            "exhausted L3 symbol candidates for '{}'",
            original_ident
        )))
    }

    /// Reuse or allocate an exact definition token, independent of any same-spelled local.
    pub(crate) fn definition_name(&mut self, orig: &str, prefix: &str) -> Result<String> {
        debug_assert!(DEFINITION_PREFIXES.contains(&prefix));
        if let Some(old) = self.l3_definitions.get(prefix).and_then(|m| m.get_forward(orig)) {
            return Ok(old.to_owned());
        }
        for nonce in 0..100_000 {
            let num = 100_000 + self.hmac_u64(prefix, orig, nonce) % 900_000;
            let fake = format!("{}{:06}", prefix, num);
            // Windows filenames are case-insensitive. Reserve both visibility variants.
            let alternate = if prefix.starts_with('C') {
                format!("c{}", &fake[1..])
            } else {
                format!("C{}", &fake[1..])
            };
            if self.reserved_repo_tokens.contains(&fake.to_ascii_lowercase())
                || self.reverse_l3(&fake).is_some() || self.reverse_l3(&alternate).is_some()
            {
                continue;
            }
            self.l3_definitions.entry(prefix.to_owned()).or_default()
                .insert_strict("l3_definitions", orig.to_owned(), fake.clone())?;
            return Ok(fake);
        }
        Err(CosveilError::Vault(format!("exhausted {} definition names", prefix)))
    }

    pub(crate) fn reverse_l3(&self, fake: &str) -> Option<&str> {
        self.l3_symbols.get_reverse(fake).or_else(|| {
            self.l3_definitions.get(l3_prefix(fake)?)?.get_reverse(fake)
        })
    }

    /// Record a bijective file path mapping (`original_rel_posix <-> shadow_rel_posix`).
    pub fn record_path_mapping(&mut self, original_rel: &str, shadow_rel: &str) -> Result<()> {
        self.paths
            .insert_strict("paths", original_rel.to_string(), shadow_rel.to_string())
    }

    /// Record a bijective package/module path mapping (`original_pkg <-> shadow_pkg`).
    pub fn record_package_mapping(&mut self, original_pkg: &str, shadow_pkg: &str) -> Result<()> {
        self.packages
            .insert_strict("packages", original_pkg.to_string(), shadow_pkg.to_string())
    }
}

/// Format a deterministic L1 placeholder from a 64-bit HMAC output.
fn format_l1_candidate(category: L1Category, h: u64) -> String {
    let six_digits = (h % 999_999) + 1;
    match category {
        L1Category::Secret => format!("COSVEIL_SECRET_{:06}", six_digits),
        L1Category::AwsKey => format!("COSVEIL_AWSKEY_{:06}", six_digits),
        L1Category::Jwt => format!("COSVEIL_JWT_{:06}", six_digits),
        L1Category::PrivateKey => format!("COSVEIL_PRIVKEY_{:06}", six_digits),
        L1Category::Password => format!("COSVEIL_PASS_{:06}", six_digits),
        L1Category::IpAddress => {
            // Use RFC 5737 documentation TEST-NET ranges (762 slots), never RFC 1918 private ranges.
            let slot = (h % 762) as u32;
            let block = slot / 254;
            let host = (slot % 254) + 1;
            match block {
                0 => format!("198.51.100.{}", host),
                1 => format!("203.0.113.{}", host),
                _ => format!("192.0.2.{}", host),
            }
        }
        L1Category::InternalDomain => format!("svc-{:06}.example.test", six_digits),
        L1Category::Email => format!("user{:06}@example.invalid", six_digits),
        L1Category::LocalPath => format!("/workspace/masked_path_{:06}", six_digits),
    }
}

/// Synthesize a deterministic pronounceable lowercase pseudoword ending in a safe consonant.
fn synthesize_pronounceable_stem(h: u64) -> String {
    let o = SYNTH_ONSETS[((h & 0xFFFF) as usize) % SYNTH_ONSETS.len()];
    let v1 = SYNTH_VOWELS[(((h >> 16) & 0xFF) as usize) % SYNTH_VOWELS.len()];
    let m = SYNTH_MIDDLES[(((h >> 24) & 0xFFFF) as usize) % SYNTH_MIDDLES.len()];
    let v2 = SYNTH_VOWELS[(((h >> 40) & 0xFF) as usize) % SYNTH_VOWELS.len()];
    let c = SYNTH_CODAS[(((h >> 48) & 0xFFFF) as usize) % SYNTH_CODAS.len()];
    format!("{}{}{}{}{}", o, v1, m, v2, c)
}

/// Check whether `placeholder` appears in `text` at category-appropriate token boundaries.
fn contains_l1_placeholder_at_boundary(
    text: &str,
    placeholder: &str,
    category: Option<L1Category>,
) -> bool {
    let bytes = text.as_bytes();
    let mut search_start = 0usize;
    while let Some(rel) = text[search_start..].find(placeholder) {
        let start = search_start + rel;
        let end = start + placeholder.len();
        let left_ok = if start == 0 {
            true
        } else {
            !is_l1_continuation_byte(bytes[start - 1], category, true)
        };
        let right_ok = if end >= bytes.len() {
            true
        } else {
            !is_l1_continuation_byte(bytes[end], category, false) || crate::l1::sentence_stop(bytes, end)
        };
        if left_ok && right_ok {
            return true;
        }
        search_start = start + 1;
        while search_start < text.len() && !text.is_char_boundary(search_start) {
            search_start += 1;
        }
    }
    false
}

fn is_l1_continuation_byte(b: u8, category: Option<L1Category>, is_left: bool) -> bool {
    match category {
        Some(L1Category::IpAddress) => b.is_ascii_digit() || b == b'.',
        Some(L1Category::InternalDomain) => {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'.'
        }
        Some(L1Category::Email) => {
            b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-' || b == b'@'
        }
        Some(L1Category::LocalPath) => {
            if is_left {
                b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'/'
            } else {
                b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
            }
        }
        _ => b.is_ascii_alphanumeric() || b == b'_',
    }
}

/// Offline helper for `cosveil audit`: returns true if `token` matches a CoSVeil L1 placeholder
/// format (so standalone `audit` on a shadow dir without `vault.json` avoids false positives).
pub fn is_cosveil_l1_placeholder(token: &str) -> bool {
    let t = token.trim();
    RE_L1_PLACEHOLDER_SHAPES.find(t).map_or(false, |m| m.start() == 0 && m.end() == t.len())
}

/// Offline helper for `cosveil audit`: returns true if `ident` is a CoSVeil L3 obfuscated symbol.
pub fn is_cosveil_l3_symbol(ident: &str) -> bool {
    l3_prefix(ident).is_some()
}

const DEFINITION_PREFIXES: &[&str] = &[
    "CvType", "cvType", "CvFn", "cvFn", "CvFld", "cvFld", "CvVar", "cvVar",
];

/// Exact aliases at identifier boundaries, including the Pascal/snake compounds
/// an AI can invent (e.g. `CvType123456Builder`). Never match a longer digit run.
pub(crate) fn l3_occurrences(text: &str) -> impl Iterator<Item = regex::Match<'_>> {
    static SHAPE: Lazy<Regex> = Lazy::new(|| Regex::new(r"[Cc]v(?:Type|Fn|Fld|Var|Sym)[0-9]{6}").unwrap());
    SHAPE.find_iter(text).filter(move |m| {
        let left = m.start().checked_sub(1).map(|i| text.as_bytes()[i]);
        let right = text.as_bytes().get(m.end());
        left.map_or(true, |b| !b.is_ascii_alphanumeric() || m.as_str().starts_with('C'))
            && right.map_or(true, |b| !b.is_ascii_alphanumeric() || b.is_ascii_uppercase())
    })
}

fn l3_prefix(ident: &str) -> Option<&str> {
    let n = ident.len().checked_sub(6)?;
    let pre = ident.get(..n)?;
    if ident[n..].bytes().all(|b| b.is_ascii_digit())
        && (matches!(pre, "cvSym" | "CvSym") || DEFINITION_PREFIXES.contains(&pre))
    {
        Some(pre)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_pool() -> &'static [&'static str] {
        &[
            "velrik", "torvek", "nalvor", "calvik", "fenrik", "sorven", "brenik", "darvel",
            "korven", "melrik",
        ]
    }

    fn sample_forbidden() -> BTreeSet<String> {
        ["string", "class", "func", "service", "alpha", "beta"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn vault_determinism_same_seed_same_mappings() {
        let forbidden = sample_forbidden();
        let mut v1 = Vault::new_deterministic("repo-seed-42");
        let mut v2 = Vault::new_deterministic("repo-seed-42");

        // Feed stems in opposite order; non-colliding HMAC slots must still match identically.
        let s1_a = v1
            .get_or_create_stem("payroll", Some("payrolls"), sample_pool(), &forbidden)
            .unwrap();
        let s1_b = v1
            .get_or_create_stem("subsidiary", Some("subsidiaries"), sample_pool(), &forbidden)
            .unwrap();

        let s2_b = v2
            .get_or_create_stem("subsidiary", Some("subsidiaries"), sample_pool(), &forbidden)
            .unwrap();
        let s2_a = v2
            .get_or_create_stem("payroll", Some("payrolls"), sample_pool(), &forbidden)
            .unwrap();

        assert_eq!(s1_a.fake, s2_a.fake);
        assert_eq!(s1_b.fake, s2_b.fake);
        assert_ne!(s1_a.fake, s1_b.fake);

        let ip1 = v1.get_or_create_l1(L1Category::IpAddress, "10.24.8.15").unwrap();
        let ip2 = v2.get_or_create_l1(L1Category::IpAddress, "10.24.8.15").unwrap();
        assert_eq!(ip1, ip2);
        assert!(is_cosveil_l1_placeholder(&ip1));
        assert!(!ip1.starts_with("10."));
    }

    #[test]
    fn vault_roundtrip_serialization_and_integrity() {
        let dir = TempDir::new().unwrap();
        let forbidden = sample_forbidden();
        let mut vault = Vault::new_deterministic("roundtrip-test");
        vault.register_repo_tokens(["existingword", "alpha"]);

        vault
            .get_or_create_l1(L1Category::Secret, "sk_live_acme_1234567890")
            .unwrap();
        vault
            .get_or_create_l1(L1Category::Email, "alice@acme-corp.com")
            .unwrap();
        vault
            .get_or_create_l1(L1Category::InternalDomain, "jira.acme-corp.internal")
            .unwrap();
        vault
            .get_or_create_stem("payroll", Some("payrolls"), sample_pool(), &forbidden)
            .unwrap();
        vault
            .get_or_create_stem("subsidiary", Some("subsidiaries"), sample_pool(), &forbidden)
            .unwrap();
        vault
            .get_or_create_l3_symbol("internalHelper", false, &forbidden)
            .unwrap();
        vault
            .get_or_create_l3_symbol("ExportedLedger", true, &forbidden)
            .unwrap();
        vault
            .record_path_mapping("com/acme/Payroll.java", "com/velrik/Torvek.java")
            .unwrap();
        vault
            .record_package_mapping("com.acme.payroll", "com.velrik.torvek")
            .unwrap();

        vault.save(dir.path()).unwrap();
        let loaded = Vault::load(dir.path()).unwrap();
        assert_eq!(vault, loaded);
    }

    #[test]
    fn vault_rejects_bijectivity_violations_and_collisions() {
        let mut map = BijectiveMap::new();
        map.insert_strict("stems", "payroll".to_string(), "velrik".to_string())
            .unwrap();
        // Idempotent re-insert succeeds.
        map.insert_strict("stems", "payroll".to_string(), "velrik".to_string())
            .unwrap();
        // Same original -> different fake fails.
        assert!(map
            .insert_strict("stems", "payroll".to_string(), "torvek".to_string())
            .is_err());
        // Different original -> same fake fails.
        assert!(map
            .insert_strict("stems", "ledger".to_string(), "velrik".to_string())
            .is_err());

        // Corrupt reverse map manually -> verify_integrity must fail.
        let mut vault = Vault::new_deterministic("corrupt-test");
        vault
            .stems
            .insert_strict("stems", "payroll".to_string(), "velrik".to_string())
            .unwrap();
        vault.stem_entries.insert(
            "payroll".to_string(),
            StemEntry {
                original: "payroll".to_string(),
                fake: "velrik".to_string(),
                original_plural: Some("payrolls".to_string()),
                fake_plural: "velriks".to_string(),
                pinned: false,
            },
        );
        vault.verify_integrity().unwrap();

        vault.stems.reverse.insert("velrik".to_string(), "tampered".to_string());
        assert!(vault.verify_integrity().is_err());
    }

    #[test]
    fn vault_skips_existing_repo_tokens_and_handles_pool_exhaustion() {
        let forbidden = sample_forbidden();
        let mut vault = Vault::new_deterministic("collision-guard");
        // Put ALL pool words into reserved_repo_tokens so none of them can be assigned!
        vault.register_repo_tokens(sample_pool().iter().copied());

        let entry = vault
            .get_or_create_stem("payroll", Some("payrolls"), sample_pool(), &forbidden)
            .unwrap();

        assert!(
            !sample_pool().contains(&entry.fake.as_str()),
            "assigned '{}' which collided with existing repo token",
            entry.fake
        );
        assert!(!entry.fake.ends_with('s'));
        assert!(is_valid_stem_identifier(&entry.fake));

        // Reverse plural lookup must recover exact entry.
        let (found, is_plural) = vault.reverse_lookup_stem(&entry.fake_plural).unwrap();
        assert!(is_plural);
        assert_eq!(found.original, "payroll");
        assert_eq!(found.original_plural.as_deref(), Some("payrolls"));
    }

    #[test]
    fn vault_pinned_stem_rejects_forbidden_and_duplicates() {
        let forbidden = sample_forbidden();
        let mut vault = Vault::new_deterministic("pinned-test");

        assert!(vault
            .register_pinned_stem("payroll", "string", None, &forbidden)
            .is_err());

        vault
            .register_pinned_stem("payroll", "xenvor", Some("payrolls"), &forbidden)
            .unwrap();

        // Duplicate target fails.
        assert!(vault
            .register_pinned_stem("ledger", "xenvor", None, &forbidden)
            .is_err());

        // Plural target collision fails.
        assert!(vault
            .register_pinned_stem("ledger", "xenvors", None, &forbidden)
            .is_err());
    }

    #[test]
    fn vault_l3_preserves_go_visibility_casing() {
        let forbidden = sample_forbidden();
        let mut vault = Vault::new_deterministic("l3-casing");

        let exported = vault
            .get_or_create_l3_symbol("PayrollLedger", true, &forbidden)
            .unwrap();
        let unexported = vault
            .get_or_create_l3_symbol("payrollCache", false, &forbidden)
            .unwrap();

        assert!(exported.as_bytes()[0].is_ascii_uppercase());
        assert!(unexported.as_bytes()[0].is_ascii_lowercase());
        assert!(is_cosveil_l3_symbol(&exported));
        assert!(is_cosveil_l3_symbol(&unexported));
        assert_eq!(
            vault.l3_symbols.get_reverse(&exported),
            Some("PayrollLedger")
        );
        assert_eq!(
            vault.l3_symbols.get_reverse(&unexported),
            Some("payrollCache")
        );
    }

    #[test]
    fn l3_roles_are_bijective_across_namespaces_and_probe_reserved_identifiers() {
        let mut v = Vault::new_deterministic("cross-role");
        let ty = v.definition_name("Item", "CvType").unwrap();
        let fun = v.definition_name("Item", "CvFn").unwrap();
        let local = v.get_or_create_l3_symbol("Item",true,&BTreeSet::new()).unwrap();
        let mut other = Vault::new_deterministic("cross-role");
        assert_eq!(other.definition_name("Item","CvFn").unwrap(),fun);
        assert_eq!(other.definition_name("Item","CvType").unwrap(),ty);
        let loaded = Vault::from_json_str(&v.to_json_pretty().unwrap()).unwrap();
        for key in [&ty,&fun,&local] { assert_eq!(loaded.reverse_l3(key),Some("Item")); }
        let mut reserved = Vault::new_deterministic("cross-role");
        reserved.register_repo_tokens([ty.to_ascii_lowercase()]);
        assert_ne!(reserved.definition_name("Item","CvType").unwrap(),ty);
        v.l3_definitions.get_mut("CvType").unwrap().reverse.clear();
        assert!(v.verify_integrity().is_err());
    }

    #[test]
    fn longest_match_ordering_prevents_prefix_corruption() {
        let mut map = BijectiveMap::new();
        map.insert_strict("l1", "10.24.8.15".to_string(), "198.51.100.1".to_string())
            .unwrap();
        map.insert_strict("l1", "10.24.8.150".to_string(), "198.51.100.2".to_string())
            .unwrap();

        let ordered = map.longest_forward_pairs();
        assert_eq!(ordered[0].0, "10.24.8.150");
        assert_eq!(ordered[1].0, "10.24.8.15");
    }

    #[test]
    fn vault_l1_allocation_skips_reserved_repo_literals_and_detects_collisions() {
        // First determine what placeholder `10.0.0.1` would normally receive for this seed.
        let mut probe = Vault::new_deterministic("l1-collision-seed");
        let default_ip = probe
            .get_or_create_l1(L1Category::IpAddress, "10.0.0.1")
            .unwrap();

        // Now create a fresh vault where the repo already contains that literal TEST-NET IP.
        let mut guarded = Vault::new_deterministic("l1-collision-seed");
        guarded.register_repo_text_l1_guards(&format!(
            "docs: example={}\nemail=user000001@example.invalid\n",
            default_ip
        ));
        let allocated_ip = guarded
            .get_or_create_l1(L1Category::IpAddress, "10.0.0.1")
            .unwrap();
        assert_ne!(
            allocated_ip, default_ip,
            "newly allocated L1 IP must skip existing literal TEST-NET IP in repo"
        );
        assert!(is_cosveil_l1_placeholder(&allocated_ip));

        // Simulate Astra E5 incremental export: `default_ip` is active in `probe`, then later
        // added literally to a source file. `find_colliding_l1_placeholders` must detect it!
        let colliding_src = format!("example={}\nother=10.0.0.2\n", default_ip);
        let hits = probe.find_colliding_l1_placeholders(&colliding_src);
        assert_eq!(hits, vec![(default_ip.clone(), "10.0.0.1".to_string())]);

        // Ensure boundary safety: a longer IP sharing a prefix must NOT false-positive.
        let mut prefix_vault = Vault::new_deterministic("prefix-ip");
        prefix_vault
            .l1_tokens
            .insert_strict(
                "l1_tokens",
                "10.0.0.1".to_string(),
                "198.51.100.1".to_string(),
            )
            .unwrap();
        prefix_vault
            .l1_categories
            .insert("198.51.100.1".to_string(), L1Category::IpAddress);
        assert!(prefix_vault
            .find_colliding_l1_placeholders("example=198.51.100.12\n")
            .is_empty());
        assert_eq!(
            prefix_vault.find_colliding_l1_placeholders("example=198.51.100.1:8080\n"),
            vec![("198.51.100.1".to_string(), "10.0.0.1".to_string())]
        );
    }

    #[test]
    fn vault_deserializes_legacy_json_without_reserved_l1_values() {
        let legacy_json = r#"{
            "schema_version": 1,
            "seed_hex": "0123456789abcdef0123456789abcdef",
            "l1_tokens": { "forward": {}, "reverse": {} },
            "stems": { "forward": {}, "reverse": {} },
            "l3_symbols": { "forward": {}, "reverse": {} },
            "paths": { "forward": {}, "reverse": {} },
            "packages": { "forward": {}, "reverse": {} }
        }"#;
        let v = Vault::from_json_str(legacy_json).unwrap();
        assert!(v.reserved_l1_values.is_empty());
    }
}
