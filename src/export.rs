//! `cosveil export [path] --out <shadow-dir> [--level l1|l2|l3] [--force]` implementation:
//! produce offline anonymized shadow workspace in a sibling staging directory + strictly isolated
//! clean baseline `git init && git commit`, excluding `.cosveil/`, original `.git/` history, and
//! symlinks/reparse points, decoding UTF-8/UTF-16 text files, protecting pending shadow work on
//! re-export unless `--force`, and persisting shadow baseline state strictly to
//! `<original-repo>/.cosveil/shadow-state.json`.
//!
//! Owned by the `audit-cli` worker.

use crate::config::{
    cosveil_dir, Config, ShadowExportState, ShadowFileRecord, ShadowStateStore, COSVEIL_DIR,
};
use crate::init::{
    extract_repo_tokens, is_symlink_or_reparse, normalize_path_for_guard, sync_pinned_glossary,
    verify_cosveil_dir_not_symlinked, walk_repo_inventory, IsolatedGitEnv,
};
use crate::lang::{self, wordlists};
use crate::mapper;
use crate::slice::{self, Form};
pub use crate::slice::DependencyMode;
use crate::types::{
    decode_text_with_encoding, encode_text_with_encoding, normalize_rel_path, sha256_hex,
    unix_timestamp_secs, AnonymizationLevel, CosveilError, ExportReport, FileAnalysis,
    LanguageKind, Result, TextEncoding,
};
use crate::vault::{EmittedAliases, Vault};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

const BASELINE_IDENTITY_LINE: &str = "CoSVeil Baseline|baseline@example.invalid|cosveil baseline";

/// Options for `cosveil export`.
#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub repo_root: PathBuf,
    pub out_dir: PathBuf,
    /// Optional CLI override; falls back to `config.default_level` (`L2`).
    pub level: Option<AnonymizationLevel>,
}

enum ExportSourceEntry {
    Binary {
        rel_posix: String,
        bytes: Vec<u8>,
    },
    Text {
        rel_path: PathBuf,
        rel_posix: String,
        kind: LanguageKind,
        content: String,
        encoding: TextEncoding,
        original_bytes: Vec<u8>,
    },
}

/// RAII cleanup guard ensuring temporary sibling staging/backup directories are removed on error.
pub(crate) struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        TempDirGuard { path: Some(path) }
    }

    pub(crate) fn close(mut self) -> Result<()> {
        if let Some(ref path) = self.path {
            clear_readonly_recursive(path);
            fs::remove_dir_all(path).map_err(|e| CosveilError::io(path, e))?;
        }
        self.disarm();
        Ok(())
    }

    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            if p.exists() {
                clear_readonly_recursive(p);
                let _ = fs::remove_dir_all(p);
            }
        }
    }
}

/// Export an anonymized shadow workspace (default safe mode: refuses to overwrite pending/dirty
/// shadow edits or unverified non-empty destinations).
pub fn run_export(opts: &ExportOptions) -> Result<ExportReport> {
    run_export_with_force(opts, false)
}

/// Export an anonymized shadow workspace, optionally allowing overwrite of a dirty/committed
/// existing CoSVeil shadow directory when `force == true`.
pub fn run_export_with_force(opts: &ExportOptions, force: bool) -> Result<ExportReport> {
    run_export_with_selection(opts, force, &[], None)
}

/// The ordinary exporter with optional, repository-relative selection. An empty
/// selection retains the original full-export contract and its public options.
pub fn run_export_with_selection(
    opts: &ExportOptions,
    force: bool,
    only: &[String],
    deps: Option<DependencyMode>,
) -> Result<ExportReport> {
    if only.is_empty() && deps.is_some() {
        return Err(CosveilError::Config("--deps requires --only".into()));
    }
    if !opts.repo_root.is_dir() {
        return Err(CosveilError::Config(format!(
            "repository path '{}' does not exist or is not a directory",
            opts.repo_root.display()
        )));
    }

    verify_cosveil_dir_not_symlinked(&opts.repo_root)?;
    validate_out_dir_safety(&opts.repo_root, &opts.out_dir)?;

    let config = Config::load(&opts.repo_root)?;
    let reserved = wordlists::reserved_words_set(&config.protected_words);
    config.validate(&reserved)?;

    let mut vault = Vault::load(&opts.repo_root)?;
    vault.check_write_provider()?;
    let existing_state_store = ShadowStateStore::load_or_default(&opts.repo_root)?;

    // S1 pre-flight guard: verify destination safety BEFORE touching anything on disk.
    verify_destination_before_export(&opts.out_dir, &existing_state_store, force)?;

    let level = opts.level.unwrap_or(config.default_level);
    let effective_comment_policy = config.comment_policy.resolve(level);

    // Deterministic sorted walk skipping `.git/`, `.cosveil/`, symlinks/reparse points,
    // `config.ignore_patterns`, `.gitignore` rules (fail-closed), and `out_dir` if nested.
    let mut omitted_paths = if only.is_empty() {
        None
    } else {
        Some(BTreeSet::new())
    };
    let mut walked = walk_repo_inventory(
        &opts.repo_root,
        &config,
        Some(&opts.out_dir),
        omitted_paths.as_mut(),
    )?;
    if let Some(names) = &mut omitted_paths {
        names.extend(walked.iter().map(|f| f.rel_posix.clone()));
    }
    let targets = if only.is_empty() {
        None
    } else {
        walked.retain(|f| !f.rel_posix.split('/').any(slice::forbidden_component));
        Some(slice::targets(&opts.repo_root, only, &walked)?)
    };

    let mut entries: Vec<ExportSourceEntry> = Vec::with_capacity(walked.len());
    let mut text_pairs: Vec<(PathBuf, String)> = Vec::new();

    for wf in walked {
        let by_ext = LanguageKind::from_path(&wf.rel_path);
        // Opaque assets never contribute to the index or dependency graph.
        if by_ext == LanguageKind::Binary && targets.as_ref().map_or(false, |t| !t.files.contains(&wf.rel_path)) {
            continue;
        }
        let bytes = fs::read(&wf.abs_path).map_err(|e| CosveilError::io(&wf.abs_path, e))?;
        if by_ext == LanguageKind::Binary {
            entries.push(ExportSourceEntry::Binary {
                rel_posix: wf.rel_posix,
                bytes,
            });
            continue;
        }

        // S3: Decode UTF-8 (with/without BOM) AND UTF-16 LE/BE text files instead of blindly
        // copying UTF-16 configuration files verbatim as binary.
        match decode_text_with_encoding(&bytes) {
            Some((content, encoding)) => {
                vault.register_repo_tokens(extract_repo_tokens(&content));
                // E5 pre-pass: guard existing L1-shaped literals in repo before allocating new L1 tokens.
                vault.register_repo_text_l1_guards(&content);
                text_pairs.push((wf.rel_path.clone(), content.clone()));
                entries.push(ExportSourceEntry::Text {
                    rel_path: wf.rel_path,
                    rel_posix: wf.rel_posix,
                    kind: by_ext,
                    content,
                    encoding,
                    original_bytes: bytes,
                });
            }
            None => {
                entries.push(ExportSourceEntry::Binary {
                    rel_posix: wf.rel_posix,
                    bytes,
                });
            }
        }
    }

    // Pre-register pinned glossary stems and discover repo-wide vocabulary BEFORE mapping files.
    let discovery = crate::discovery::discover(&text_pairs, &config);
    let config = discovery.effective_config(&config);
    let slice = match targets {
        Some(targets) => Some(slice::plan(targets, deps.unwrap_or(DependencyMode::Full), &text_pairs, &config)?),
        None => None,
    };
    vault.dependency_words = discovery.dependencies;
    vault.go_internal_prefixes = config.internal_go_modules.clone();
    vault.forward_protected = config
        .protected_words
        .iter()
        .filter(|w| {
            !config.stem_glossary.contains_key(*w) && !config.force_anonymize_stems.contains(*w)
        })
        .cloned()
        .collect();
    // Reverse history lives in per-export file records and the persistent stem vault.
    // Rebuild derived path caches for each mapped export, including when the last
    // protected word is removed without changing any existing stem allocation.
    sync_pinned_glossary(&mut vault, &config, &reserved)?;
    if level != AnonymizationLevel::L1 {
        vault.paths.forward.clear();
        vault.paths.reverse.clear();
        vault.packages.forward.clear();
        vault.packages.reverse.clear();
    }

    if level != AnonymizationLevel::L1 {
        mapper::discover_repo_vocabulary(&text_pairs, &config, &mut vault)?;
    }
    let definitions = if level == AnonymizationLevel::L3 {
        crate::l3::build(&text_pairs, &config, &mut vault)?
    } else if level == AnonymizationLevel::L2 {
        crate::l3::python_plan(&text_pairs, &config, &mut vault, false)?
    } else {
        BTreeMap::new()
    };
    drop(text_pairs);

    // S1: Build the complete replacement shadow workspace + baseline commit in a sibling staging
    // directory first; retain the existing `--out` untouched until staging & state persistence succeed.
    let abs_out_dir = resolve_out_dir_abs(&opts.out_dir)?;
    let staging_dir = create_sibling_temp_dir(&abs_out_dir, "staging")?;
    let mut staging_guard = TempDirGuard::new(staging_dir.clone());

    let mut seen_shadow_paths: BTreeMap<String, String> = BTreeMap::new();
    let mut file_records: Vec<ShadowFileRecord> = Vec::with_capacity(entries.len());
    let mut files_exported: usize = 0;
    let mut binary_files_copied: usize = 0;
    let mut prompt_l3 = EmittedAliases::default();

    for entry in entries {
        let form = if let Some(plan) = &slice {
            let rel = match &entry {
                ExportSourceEntry::Binary { rel_posix, .. } => Path::new(rel_posix),
                ExportSourceEntry::Text { rel_path, .. } => rel_path.as_path(),
            };
            match plan.get(rel) {
                Some(form) => *form,
                None => continue,
            }
        } else {
            Form::Full
        };
        match entry {
            ExportSourceEntry::Binary { rel_posix, bytes } => {
                let raw_shadow_path = mapper::map_file_path(
                    &rel_posix,
                    LanguageKind::Binary,
                    &FileAnalysis::default(),
                    level,
                    &mut vault,
                    &config,
                )?;
                let shadow_rel_posix = validate_shadow_rel_path(&raw_shadow_path)?;
                ensure_unique_shadow_path(&mut seen_shadow_paths, &rel_posix, &shadow_rel_posix)?;
                if level == AnonymizationLevel::L2 {
                    vault.record_path_mapping(&rel_posix, &shadow_rel_posix)?;
                }

                let dest = join_posix_rel(&staging_dir, &shadow_rel_posix);
                write_file_creating_parents(&dest, &bytes)?;

                let sha = sha256_hex(&bytes);
                file_records.push(ShadowFileRecord {
                    original_path: rel_posix,
                    shadow_path: shadow_rel_posix,
                    original_sha256: sha.clone(),
                    shadow_sha256: sha,
                    is_binary: true,
                    is_skeleton: false,
                    shadow_readonly: None,
                    shadow_unix_mode: None,
                });
                files_exported += 1;
                binary_files_copied += 1;
            }
            ExportSourceEntry::Text {
                rel_path,
                rel_posix,
                kind,
                content,
                encoding,
                original_bytes,
            } => {
                let analysis = lang::analyze_file(&content, &rel_path, &config);
                let plan = definitions.get(&rel_path);
                let raw_shadow_path = mapper::map_indexed_path(
                    &rel_posix, kind, &analysis, level, &mut vault, plan,
                )?;
                let shadow_rel_posix = validate_shadow_rel_path(&raw_shadow_path)?;
                ensure_unique_shadow_path(&mut seen_shadow_paths, &rel_posix, &shadow_rel_posix)?;
                if level == AnonymizationLevel::L2 {
                    vault.record_path_mapping(&rel_posix, &shadow_rel_posix)?;
                }

                let shadow_content = mapper::anonymize_indexed(
                    &content,
                    &rel_path,
                    kind,
                    level,
                    effective_comment_policy,
                    &mut vault,
                    &config,
                    plan,
                )
                .map_err(|err| match err {
                    CosveilError::VaultCollision {
                        namespace,
                        original,
                        fake,
                        reason,
                    } => CosveilError::VaultCollision {
                        namespace,
                        original,
                        fake,
                        reason: format!("{} in '{}'", reason, rel_posix),
                    },
                    other => other,
                })?;
                let is_skeleton = form == Form::Skeleton;
                let shadow_content = if is_skeleton {
                    slice::skeletonize(&shadow_content, kind, &rel_path)?
                } else {
                    shadow_content
                };
                let shadow_bytes = encode_text_with_encoding(&shadow_content, encoding);
                if level == AnonymizationLevel::L3 {
                    prompt_l3.observe(kind, &shadow_content);
                }

                let dest = join_posix_rel(&staging_dir, &shadow_rel_posix);
                write_file_creating_parents(&dest, &shadow_bytes)?;
                let skeleton_meta = if is_skeleton {
                    Some(fs::symlink_metadata(&dest).map_err(|e| CosveilError::io(&dest, e))?)
                } else {
                    None
                };

                file_records.push(ShadowFileRecord {
                    original_path: rel_posix,
                    shadow_path: shadow_rel_posix,
                    original_sha256: sha256_hex(&original_bytes),
                    shadow_sha256: sha256_hex(&shadow_bytes),
                    is_binary: false,
                    is_skeleton,
                    shadow_readonly: skeleton_meta.as_ref().map(|m| m.permissions().readonly()),
                    shadow_unix_mode: skeleton_meta
                        .as_ref()
                        .and_then(crate::config::shadow_unix_mode),
                });
                files_exported += 1;
            }
        }
    }

    // Hard zero-leakage post-condition: `.cosveil/` must NEVER exist inside staged shadow workspace.
    let leaked_cosveil = staging_dir.join(COSVEIL_DIR);
    if leaked_cosveil.exists() {
        return Err(CosveilError::Other(
            "invariant violation: .cosveil directory appeared inside shadow workspace".to_string(),
        ));
    }

    // S9: Strictly isolated git baseline creation inside staging directory.
    let iso_git = IsolatedGitEnv::new()?;
    let baseline_commit = init_shadow_baseline_git(&iso_git, &staging_dir)?;
    let original_head = read_git_head_optional(&iso_git, &opts.repo_root);

    if level == AnonymizationLevel::L3 {
        prompt_l3.shadow = normalize_path_for_guard(&abs_out_dir);
        vault.prompt_l3 = Some(prompt_l3);
    }

    // Validate vault integrity BEFORE swapping into final destination.
    vault.verify_integrity()?;

    // Swap staged shadow into final destination cleanly, retaining backup until vault & state are saved.
    let state_path = commit_staged_shadow_and_state(
        &opts.repo_root,
        &opts.out_dir,
        &abs_out_dir,
        &staging_dir,
        &mut staging_guard,
        force,
        &vault,
        level,
        effective_comment_policy,
        &baseline_commit,
        original_head,
        file_records,
        omitted_paths,
    )?;

    Ok(ExportReport {
        original_repo: opts.repo_root.clone(),
        shadow_dir: opts.out_dir.clone(),
        level,
        files_exported,
        binary_files_copied,
        baseline_commit,
        state_path,
    })
}

#[allow(clippy::too_many_arguments)]
fn commit_staged_shadow_and_state(
    repo_root: &Path,
    out_dir_raw: &Path,
    abs_out_dir: &Path,
    staging_dir: &Path,
    staging_guard: &mut TempDirGuard,
    force: bool,
    vault: &Vault,
    level: AnonymizationLevel,
    effective_comment_policy: crate::types::EffectiveCommentPolicy,
    baseline_commit: &str,
    original_head: Option<String>,
    file_records: Vec<ShadowFileRecord>,
    mut omitted_paths: Option<BTreeSet<String>>,
) -> Result<PathBuf> {
    let mut state_store = ShadowStateStore::load_or_default(repo_root)?;
    verify_destination_before_export(out_dir_raw, &state_store, force)?;
    // Move the old directory as one unit, never drain user files into a drop guard.
    // A failed rollback deliberately leaves the original directory at its recovery path.
    let backup = if abs_out_dir.exists() {
        let holder = create_sibling_temp_dir(abs_out_dir, "backup")?;
        let old = holder.join("previous");
        if let Err(e) = fs::rename(abs_out_dir, &old) {
            let _ = fs::remove_dir(&holder);
            return Err(CosveilError::io(abs_out_dir, e));
        }
        Some((holder, old))
    } else {
        None
    };
    let recover = |err: CosveilError| {
        if let Some((holder, old)) = &backup {
            if let Err(e) = fs::rename(old, abs_out_dir) {
                return CosveilError::Other(format!(
                    "{}; previous shadow retained at '{}': {}",
                    err,
                    old.display(),
                    e
                ));
            }
            let _ = fs::remove_dir(holder);
        }
        err
    };
    fs::rename(staging_dir, abs_out_dir).map_err(|e| recover(CosveilError::io(abs_out_dir, e)))?;
    let mut export_state = ShadowExportState::new(
        out_dir_raw,
        level,
        effective_comment_policy,
        baseline_commit.to_string(),
        original_head,
        unix_timestamp_secs(),
    );
    export_state.sliced = omitted_paths.is_some();
    for rec in file_records {
        if let Some(names) = &mut omitted_paths {
            names.remove(&rec.original_path);
        }
        export_state.record_file(rec);
    }
    export_state.omitted_paths = omitted_paths;

    state_store.upsert_export(export_state);
    let persist = vault.save_and_publish(repo_root, true, || state_store.save(repo_root));
    match persist {
        Ok(path) => {
            staging_guard.disarm();
            if let Some((holder, _)) = backup {
                clear_readonly_recursive(&holder);
                fs::remove_dir_all(&holder).map_err(|e| CosveilError::io(&holder, e))?;
            }
            Ok(path)
        }
        Err(err) => {
            if let Err(e) = fs::rename(abs_out_dir, staging_dir) {
                return Err(CosveilError::Other(format!(
                    "{}; cannot withdraw new shadow: {}; previous shadow: {:?}",
                    err, e, backup
                )));
            }
            Err(recover(err))
        }
    }
}

/// Verify an existing `--out` directory before exporting.
/// Returns `Ok(true)` if `out_dir` already exists and is non-empty (and authorized for replacement).
fn verify_destination_before_export(
    out_dir: &Path,
    state_store: &ShadowStateStore,
    force: bool,
) -> Result<bool> {
    if is_symlink_or_reparse(out_dir)? {
        return Err(CosveilError::Config(format!(
            "refusing to export to symlink or reparse-point destination '{}'",
            out_dir.display()
        )));
    }
    if !out_dir.exists() {
        return Ok(false);
    }
    if !out_dir.is_dir() {
        return Err(CosveilError::Config(format!(
            "export destination '{}' exists and is not a directory",
            out_dir.display()
        )));
    }

    let is_non_empty = fs::read_dir(out_dir)
        .map_err(|e| CosveilError::io(out_dir, e))?
        .next()
        .is_some();
    if !is_non_empty {
        return Ok(false);
    }

    let recorded_state = state_store.find_for_shadow(out_dir);
    let git_dir = out_dir.join(".git");
    if is_symlink_or_reparse(&git_dir)? {
        return Err(CosveilError::Config(format!(
            "refusing to overwrite '{}': '.git' is a symlink or reparse point",
            out_dir.display()
        )));
    }

    let iso_git = IsolatedGitEnv::new()?;
    if git_dir.is_dir() {
        crate::init::validate_shadow_git(out_dir, &iso_git)?;
    }
    let has_baseline_root = has_cosveil_baseline_root_commit(&iso_git, out_dir);

    if force {
        // Even with `--force`, refuse wiping an unrelated directory that is neither recorded in
        // shadow-state.json for this repo nor a CoSVeil baseline shadow git repo.
        if !has_baseline_root
            || !recorded_state.map_or(false, |state| {
                iso_git
                    .command(out_dir)
                    .args([
                        "merge-base",
                        "--is-ancestor",
                        &state.baseline_commit,
                        "HEAD",
                    ])
                    .output()
                    .map_or(false, |o| o.status.success())
            })
        {
            return Err(CosveilError::Config(format!(
                "refusing to overwrite non-empty directory '{}': not an existing CoSVeil shadow of this repository and baseline",
                out_dir.display()
            )));
        }
        return Ok(true);
    }

    // Default safe mode (S1): require recorded shadow state + matching baseline commit + 100% clean tree.
    let state = match recorded_state {
        Some(st) => st,
        None => {
            return Err(CosveilError::Config(format!(
                "refusing to overwrite non-empty directory '{}': not a tracked CoSVeil shadow workspace for this repository (pass an empty or new directory)",
                out_dir.display()
            )));
        }
    };

    if !git_dir.is_dir() || !has_baseline_root {
        return Err(CosveilError::Config(format!(
            "refusing to overwrite non-empty directory '{}': stale shadow-state entry does not match a valid CoSVeil baseline git repository (pass an empty directory or --force if certain)",
            out_dir.display()
        )));
    }

    let head = run_git_checked(&iso_git, out_dir, &["rev-parse", "--verify", "HEAD"], false)?
        .trim()
        .to_string();
    if head != state.baseline_commit {
        return Err(CosveilError::Config(format!(
            "refusing to overwrite shadow workspace '{}': HEAD ({}) differs from recorded baseline ({}) — pending committed AI edits may exist; restore first or pass --force",
            out_dir.display(),
            short_sha(&head),
            short_sha(&state.baseline_commit)
        )));
    }

    let commit_count = run_git_checked(
        &iso_git,
        out_dir,
        &["rev-list", "--count", "--all", "--reflog", "HEAD"],
        false,
    )?
    .trim()
    .to_string();
    if commit_count != "1" {
        return Err(CosveilError::Config(format!(
            "refusing to overwrite shadow workspace '{}': shadow repository has {} commits (expected 1 baseline commit); restore first or pass --force",
            out_dir.display(),
            commit_count
        )));
    }

    let status = run_git_checked(
        &iso_git,
        out_dir,
        &[
            "status",
            "--porcelain",
            "--ignored",
            "--untracked-files=all",
        ],
        false,
    )?;
    if !status.trim().is_empty() {
        return Err(CosveilError::Config(format!(
            "refusing to overwrite shadow workspace '{}': working tree has uncommitted, untracked, or ignored-extra files; restore first or pass --force",
            out_dir.display()
        )));
    }

    // Git status can omit assume-unchanged/skip-worktree files and empty directories.
    // Confirm the handoff tree matches exactly what this export recorded.
    let mut seen = std::collections::BTreeSet::new();
    for item in walkdir::WalkDir::new(out_dir)
        .min_depth(1)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !(e.depth() == 1 && e.file_name() == ".git"))
    {
        let e =
            item.map_err(|_| CosveilError::Config("cannot verify existing shadow tree".into()))?;
        let path = e.path();
        let rel = normalize_rel_path(path.strip_prefix(out_dir).unwrap());
        let changed = || {
            CosveilError::Config(format!(
                "shadow path '{}' differs from the export; restore first or pass --force",
                rel
            ))
        };
        if is_symlink_or_reparse(path)? {
            return Err(changed());
        }
        if e.file_type().is_dir() {
            let prefix = format!("{}/", rel);
            if !state
                .shadow_to_original
                .range(prefix.clone()..)
                .next()
                .map_or(false, |(p, _)| p.starts_with(&prefix))
            {
                return Err(changed());
            }
            continue;
        }
        let rec = state
            .original_for_shadow(&rel)
            .and_then(|p| state.files_by_original.get(p))
            .ok_or_else(changed)?;
        if !e.file_type().is_file()
            || sha256_hex(&fs::read(path).map_err(|e| CosveilError::io(path, e))?)
                != rec.shadow_sha256
        {
            return Err(changed());
        }
        seen.insert(rel);
    }
    if seen.len() != state.files_by_original.len() {
        return Err(CosveilError::Config(
            "shadow is missing recorded files; restore first or pass --force".into(),
        ));
    }

    Ok(true)
}

fn short_sha(sha: &str) -> &str {
    if sha.len() > 12 {
        &sha[..12]
    } else {
        sha
    }
}

fn has_cosveil_baseline_root_commit(iso_git: &IsolatedGitEnv, out_dir: &Path) -> bool {
    if !out_dir.join(".git").is_dir() {
        return false;
    }
    // Use `git rev-list --max-parents=0 HEAD` to locate the true root commit (NOTE: `git log --reverse -n 1`
    // applies `-n 1` before `--reverse`, returning HEAD rather than the root commit!).
    let root_out = match iso_git
        .command(out_dir)
        .args(["rev-list", "--max-parents=0", "HEAD"])
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => return false,
    };
    let root_sha = match String::from_utf8_lossy(&root_out.stdout)
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
    {
        Some(sha) => sha.to_string(),
        None => return false,
    };
    let output = iso_git
        .command(out_dir)
        .args(["show", "-s", "--format=%an|%ae|%s", &root_sha])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            String::from_utf8_lossy(&out.stdout).trim() == BASELINE_IDENTITY_LINE
        }
        _ => false,
    }
}

fn resolve_out_dir_abs(out_dir: &Path) -> Result<PathBuf> {
    if out_dir.is_absolute() {
        Ok(out_dir.to_path_buf())
    } else {
        let cwd = std::env::current_dir().map_err(|e| CosveilError::io(out_dir, e))?;
        Ok(cwd.join(out_dir))
    }
}

pub(crate) fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(false).create(path)
}

fn create_sibling_temp_dir(abs_out_dir: &Path, label: &str) -> Result<PathBuf> {
    create_sibling_dir_with(abs_out_dir, label, |path| fs::create_dir(path))
}
pub(crate) fn private_handoff_staging(abs_out_dir: &Path) -> Result<PathBuf> {
    create_sibling_dir_with(abs_out_dir, "staging-handoff", create_private_dir)
}
fn create_sibling_dir_with(
    abs_out_dir: &Path,
    label: &str,
    create: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<PathBuf> {
    let parent = abs_out_dir.parent().ok_or_else(|| {
        CosveilError::Config(format!(
            "cannot determine parent directory for export destination '{}'",
            abs_out_dir.display()
        ))
    })?;
    fs::create_dir_all(parent).map_err(|e| CosveilError::io(parent, e))?;

    let base_name = abs_out_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("shadow");
    let seq = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = parent.join(format!(
        ".cosveil-{}-{}-{}-{}-{}",
        label,
        base_name,
        std::process::id(),
        seq,
        nanos
    ));
    create(&dir).map_err(|e| CosveilError::io(&dir, e))?;
    Ok(dir)
}

fn validate_out_dir_safety(repo_root: &Path, out_dir: &Path) -> Result<()> {
    let repo_key = normalize_path_for_guard(repo_root);
    let cosveil_key = normalize_path_for_guard(&cosveil_dir(repo_root));
    let git_key = normalize_path_for_guard(&repo_root.join(".git"));
    let out_key = normalize_path_for_guard(out_dir);

    if out_key.is_empty() || out_key == repo_key {
        return Err(CosveilError::Config(format!(
            "refusing to export shadow workspace onto the original repository root '{}'",
            out_dir.display()
        )));
    }
    if out_key == cosveil_key || out_key.starts_with(&format!("{}/", cosveil_key)) {
        return Err(CosveilError::Config(format!(
            "refusing to export shadow workspace inside '.cosveil/' ('{}')",
            out_dir.display()
        )));
    }
    if out_key == git_key || out_key.starts_with(&format!("{}/", git_key)) {
        return Err(CosveilError::Config(format!(
            "refusing to export shadow workspace inside '.git/' ('{}')",
            out_dir.display()
        )));
    }
    if repo_key.starts_with(&format!("{}/", out_key)) {
        return Err(CosveilError::Config(format!(
            "refusing to export shadow workspace to an ancestor directory ('{}') of the original repository",
            out_dir.display()
        )));
    }
    Ok(())
}

fn validate_shadow_rel_path(raw: &str) -> Result<String> {
    let norm = normalize_rel_path(Path::new(raw));
    if norm.is_empty() {
        return Err(CosveilError::Other(
            "mapped shadow path is empty".to_string(),
        ));
    }
    for comp in Path::new(&norm).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == COSVEIL_DIR || s == ".git" {
                    return Err(CosveilError::Other(format!(
                        "refusing to write forbidden path '{}' into shadow workspace",
                        norm
                    )));
                }
            }
            _ => {
                return Err(CosveilError::Other(format!(
                    "mapped shadow path '{}' contains non-relative or parent traversal components",
                    norm
                )));
            }
        }
    }
    Ok(norm)
}

fn ensure_unique_shadow_path(
    seen: &mut BTreeMap<String, String>,
    orig: &str,
    shadow: &str,
) -> Result<()> {
    let key = if cfg!(windows) {
        shadow.to_ascii_lowercase()
    } else {
        shadow.to_string()
    };
    if let Some(prev_orig) = seen.insert(key, orig.to_string()) {
        if prev_orig != orig {
            return Err(CosveilError::VaultCollision {
                namespace: "paths".to_string(),
                original: orig.to_string(),
                fake: shadow.to_string(),
                reason: format!(
                    "shadow path collides with another exported file '{}'",
                    prev_orig
                ),
            });
        }
    }
    Ok(())
}

fn join_posix_rel(root: &Path, rel_posix: &str) -> PathBuf {
    let mut dest = root.to_path_buf();
    for seg in rel_posix.split('/') {
        if !seg.is_empty() {
            dest.push(seg);
        }
    }
    dest
}

fn write_file_creating_parents(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| CosveilError::io(parent, e))?;
    }
    fs::write(dest, bytes).map_err(|e| CosveilError::io(dest, e))?;
    Ok(())
}

fn clear_readonly_recursive(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if crate::init::metadata_is_symlink_or_reparse(&meta) {
            return;
        }
        let mut perms = meta.permissions();
        if cfg!(windows) && perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if let Ok(read_dir) = fs::read_dir(path) {
                for entry in read_dir.flatten() {
                    clear_readonly_recursive(&entry.path());
                }
            }
        }
    }
}

fn init_shadow_baseline_git(iso_git: &IsolatedGitEnv, shadow_dir: &Path) -> Result<String> {
    // This is a new, unpublished shadow. Seed only our fixed local settings;
    // git init adds the platform-specific core settings using its empty template.
    // Create both paths exclusively: never configure an existing repository.
    let git = shadow_dir.join(".git");
    fs::create_dir(&git).map_err(|e| CosveilError::io(&git, e))?;
    let config_path = git.join("config");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&config_path)
        .and_then(|mut file| {
            file.write_all(
                b"[user]\n\tname = CoSVeil Baseline\n\temail = baseline@example.invalid\n\
                  [commit]\n\tgpgSign = false\n\
                  [core]\n\tautocrlf = false\n\tquotePath = false\n",
            )
        })
        .map_err(|e| CosveilError::io(&config_path, e))?;
    let template_arg = iso_git.template_arg();
    run_git_checked(iso_git, shadow_dir, &["init", &template_arg], false)?;
    // Preserve literal exported bytes as restore's baseline regardless of source
    // attributes (normalization, ident, working-tree-encoding, or clean filters).
    let info = shadow_dir.join(".git/info");
    fs::create_dir_all(&info).map_err(|e| CosveilError::io(&info, e))?;
    let attrs = info.join("attributes");
    fs::write(
        &attrs,
        "* -text -ident -filter !working-tree-encoding !eol\n",
    )
    .map_err(|e| CosveilError::io(&attrs, e))?;
    run_git_checked(iso_git, shadow_dir, &["add", "--force", "-A"], false)?;
    run_git_checked(
        iso_git,
        shadow_dir,
        &[
            "commit",
            "--no-verify",
            "--allow-empty",
            "-m",
            "cosveil baseline",
        ],
        true,
    )?;

    let sha = run_git_checked(iso_git, shadow_dir, &["rev-parse", "HEAD"], false)?;
    let trimmed = sha.trim().to_string();
    if trimmed.is_empty() {
        return Err(CosveilError::Git(
            "git rev-parse HEAD returned empty baseline commit SHA".to_string(),
        ));
    }
    Ok(trimmed)
}

fn run_git_checked(
    iso_git: &IsolatedGitEnv,
    dir: &Path,
    args: &[&str],
    force_baseline_author: bool,
) -> Result<String> {
    let mut cmd = iso_git.command(dir);
    cmd.args(args);

    if force_baseline_author {
        cmd.env("GIT_AUTHOR_NAME", "CoSVeil Baseline")
            .env("GIT_AUTHOR_EMAIL", "baseline@example.invalid")
            .env("GIT_COMMITTER_NAME", "CoSVeil Baseline")
            .env("GIT_COMMITTER_EMAIL", "baseline@example.invalid");
    }

    let output = cmd
        .output()
        .map_err(|e| CosveilError::Git(format!("failed to invoke git {:?}: {}", args, e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(CosveilError::Git(format!(
            "git {:?} failed (exit {:?}): {} {}",
            args,
            output.status.code(),
            stderr.trim(),
            stdout.trim()
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn read_git_head_optional(iso_git: &IsolatedGitEnv, repo_root: &Path) -> Option<String> {
    let output = iso_git
        .command(repo_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if sha.is_empty() {
        None
    } else {
        Some(sha)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init::{run_init, InitOptions};
    use tempfile::TempDir;

    #[test]
    fn export_refuses_out_dir_equal_to_repo_or_inside_cosveil() {
        let repo = TempDir::new().unwrap();
        run_init(&InitOptions {
            repo_root: repo.path().to_path_buf(),
        })
        .unwrap();

        let err_same = run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: repo.path().to_path_buf(),
            level: None,
        })
        .unwrap_err();
        assert!(err_same.to_string().contains("original repository root"));

        let err_cosveil = run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: repo.path().join(".cosveil").join("nested"),
            level: None,
        })
        .unwrap_err();
        assert!(err_cosveil.to_string().contains(".cosveil"));
    }

    #[test]
    fn export_creates_clean_baseline_git_and_preserves_binary_and_skips_gitignored() {
        let repo = TempDir::new().unwrap();
        let shadow = TempDir::new().unwrap();

        fs::write(
            repo.path().join(".gitignore"),
            "target/\n*.class\nignored_dir/\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("src")).unwrap();
        fs::write(
            repo.path().join("src/App.java"),
            "public class App {\r\n    String x = \"hello\";\r\n}\r\n",
        )
        .unwrap();

        let png_bytes: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF];
        fs::write(repo.path().join("logo.png"), &png_bytes).unwrap();

        fs::create_dir_all(repo.path().join("target")).unwrap();
        fs::write(repo.path().join("target/SecretBuild.class"), b"secret").unwrap();
        fs::create_dir_all(repo.path().join("ignored_dir")).unwrap();
        fs::write(repo.path().join("ignored_dir/secret.txt"), b"nope").unwrap();

        run_init(&InitOptions {
            repo_root: repo.path().to_path_buf(),
        })
        .unwrap();

        let report = run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: shadow.path().to_path_buf(),
            level: Some(AnonymizationLevel::L2),
        })
        .unwrap();

        assert_eq!(report.level, AnonymizationLevel::L2);
        assert_eq!(report.binary_files_copied, 1);
        assert!(!report.baseline_commit.is_empty());
        assert!(report.state_path.is_file());

        assert!(!shadow.path().join(".cosveil").exists());
        assert!(!shadow.path().join("target").exists());
        assert!(!shadow.path().join("ignored_dir").exists());
        assert_eq!(fs::read(shadow.path().join("logo.png")).unwrap(), png_bytes);

        let iso = IsolatedGitEnv::new().unwrap();
        let log = run_git_checked(
            &iso,
            shadow.path(),
            &["log", "-1", "--format=%an|%ae|%s"],
            false,
        )
        .unwrap();
        assert_eq!(log.trim(), BASELINE_IDENTITY_LINE);
        let local =
            run_git_checked(&iso, shadow.path(), &["config", "--local", "--list"], false).unwrap();
        for setting in [
            "user.name=CoSVeil Baseline",
            "user.email=baseline@example.invalid",
            "commit.gpgsign=false",
            "core.autocrlf=false",
            "core.quotepath=false",
        ] {
            assert!(
                local.lines().any(|line| line == setting),
                "missing {}",
                setting
            );
        }

        let store = ShadowStateStore::load(repo.path()).unwrap();
        let state = store.find_for_shadow(shadow.path()).unwrap();
        assert_eq!(state.baseline_commit, report.baseline_commit);
        assert!(state.files_by_original.contains_key("logo.png"));
        assert!(state.files_by_original["logo.png"].is_binary);
    }

    #[test]
    fn export_rejects_glossary_collision_in_config() {
        let repo = TempDir::new().unwrap();
        let shadow = TempDir::new().unwrap();

        run_init(&InitOptions {
            repo_root: repo.path().to_path_buf(),
        })
        .unwrap();

        let mut cfg = Config::load(repo.path()).unwrap();
        cfg.stem_glossary
            .insert("payroll".to_string(), "xeno".to_string());
        cfg.stem_glossary
            .insert("ledger".to_string(), "xeno".to_string());
        cfg.save(repo.path()).unwrap();

        let err = run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: shadow.path().to_path_buf(),
            level: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("duplicate"));
    }

    #[test]
    fn export_refuses_non_empty_unrelated_out_dir_and_protects_pending_shadow_edits() {
        let repo = TempDir::new().unwrap();
        fs::write(repo.path().join("App.java"), "public class App {}\n").unwrap();
        run_init(&InitOptions {
            repo_root: repo.path().to_path_buf(),
        })
        .unwrap();

        // 1. Unrelated non-empty directory is refused even with --force.
        let unrelated = TempDir::new().unwrap();
        let thesis = unrelated.path().join("thesis.txt");
        fs::write(&thesis, "do not delete my thesis").unwrap();

        let err = run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: unrelated.path().to_path_buf(),
            level: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("non-empty"));
        assert_eq!(
            fs::read_to_string(&thesis).unwrap(),
            "do not delete my thesis"
        );

        let err_force = run_export_with_force(
            &ExportOptions {
                repo_root: repo.path().to_path_buf(),
                out_dir: unrelated.path().to_path_buf(),
                level: None,
            },
            true,
        )
        .unwrap_err();
        assert!(err_force
            .to_string()
            .contains("not an existing CoSVeil shadow"));
        assert_eq!(
            fs::read_to_string(&thesis).unwrap(),
            "do not delete my thesis"
        );

        // 2. Unchanged shadow re-export succeeds cleanly.
        let shadow = TempDir::new().unwrap();
        run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: shadow.path().to_path_buf(),
            level: None,
        })
        .unwrap();
        run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: shadow.path().to_path_buf(),
            level: None,
        })
        .unwrap();

        // 3. Uncommitted AI edit MUST be refused without --force and preserved untouched.
        let app_shadow = shadow.path().join("App.java");
        fs::write(&app_shadow, "public class App { int aiFix = 1; }\n").unwrap();
        let err_dirty = run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: shadow.path().to_path_buf(),
            level: None,
        })
        .unwrap_err();
        assert!(
            err_dirty.to_string().contains("uncommitted")
                || err_dirty.to_string().contains("--force"),
            "unexpected error: {}",
            err_dirty
        );
        assert!(fs::read_to_string(&app_shadow)
            .unwrap()
            .contains("aiFix = 1"));

        // 4. Committed AI edit MUST also be refused without --force and git history preserved.
        let iso = IsolatedGitEnv::new().unwrap();
        run_git_checked(&iso, shadow.path(), &["add", "-A"], false).unwrap();
        run_git_checked(
            &iso,
            shadow.path(),
            &["commit", "--no-verify", "-m", "ai fix"],
            true,
        )
        .unwrap();
        let err_committed = run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: shadow.path().to_path_buf(),
            level: None,
        })
        .unwrap_err();
        assert!(
            err_committed
                .to_string()
                .contains("differs from recorded baseline"),
            "unexpected error: {}",
            err_committed
        );
        assert!(fs::read_to_string(&app_shadow)
            .unwrap()
            .contains("aiFix = 1"));

        // 5. Explicit `--force` overwrites the dirty/committed shadow cleanly.
        run_export_with_force(
            &ExportOptions {
                repo_root: repo.path().to_path_buf(),
                out_dir: shadow.path().to_path_buf(),
                level: None,
            },
            true,
        )
        .unwrap();
        assert!(!fs::read_to_string(&app_shadow).unwrap().contains("aiFix"));
    }

    #[test]
    fn export_decodes_and_anonymizes_utf16_config_files() {
        let repo = TempDir::new().unwrap();
        let shadow = TempDir::new().unwrap();

        let raw_cfg = "db.host=10.24.8.15\r\ndb.password=Pr0d#AcMe!P@y9941\r\n";
        let utf16_bytes = encode_text_with_encoding(raw_cfg, TextEncoding::Utf16LeBom);
        fs::write(repo.path().join("db.properties"), &utf16_bytes).unwrap();

        run_init(&InitOptions {
            repo_root: repo.path().to_path_buf(),
        })
        .unwrap();
        let report = run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: shadow.path().to_path_buf(),
            level: Some(AnonymizationLevel::L2),
        })
        .unwrap();

        // Must NOT be treated as binary!
        assert_eq!(report.binary_files_copied, 0);
        let exported_bytes = fs::read(shadow.path().join("db.properties")).unwrap();
        let (decoded, enc) = decode_text_with_encoding(&exported_bytes).unwrap();
        assert_eq!(enc, TextEncoding::Utf16LeBom);
        assert!(
            !decoded.contains("10.24.8.15") && !decoded.contains("Pr0d#AcMe!P@y9941"),
            "UTF-16 secrets were not anonymized: {}",
            decoded
        );
    }

    #[test]
    fn export_uses_isolated_git_template_and_ignores_host_config_s9() {
        // Verify our `IsolatedGitEnv` creates an empty template & isolated home so host git
        // templates/hooks cannot pollute `<shadow>/.git`.
        let repo = TempDir::new().unwrap();
        let shadow = TempDir::new().unwrap();
        fs::write(repo.path().join("Clean.java"), "public class Clean {}\n").unwrap();

        run_init(&InitOptions {
            repo_root: repo.path().to_path_buf(),
        })
        .unwrap();
        run_export(&ExportOptions {
            repo_root: repo.path().to_path_buf(),
            out_dir: shadow.path().to_path_buf(),
            level: Some(AnonymizationLevel::L2),
        })
        .unwrap();

        // Empty `--template=` must NOT install default Git sample hooks (`*.sample`) into `.git/hooks`.
        let hooks_dir = shadow.path().join(".git/hooks");
        if hooks_dir.is_dir() {
            let count = fs::read_dir(&hooks_dir).unwrap().count();
            assert_eq!(
                count, 0,
                "expected zero template hooks inside shadow .git/hooks"
            );
        }
    }
}
