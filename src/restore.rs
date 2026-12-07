//! Surgical git-diff restore from shadow workspace back to the original repository.
//!
//! Reads committed and uncommitted changes (modified, untracked/added, renamed, deleted)
//! since the baseline commit recorded in `.cosveil/shadow-state.json`, reverse-maps symbols
//! (including newly AI-invented identifiers and files), checks for conflicts in the original
//! repository, previews unified diffs in `--dry-run`, and applies cleanly in `--apply`.
//!
//! Owned by the `engine` worker.

use crate::config::{is_initialized, Config, ShadowExportState, ShadowStateStore, COSVEIL_DIR};
use crate::init::{
    is_symlink_or_reparse, validate_shadow_git, verify_cosveil_dir_not_symlinked, IsolatedGitEnv,
};
use crate::mapper;
use crate::types::{
    decode_text_utf8_or_utf16, decode_text_with_encoding, encode_text_with_encoding,
    is_likely_binary, normalize_rel_path, sha256_hex, ConflictItem, CosveilError, FileChangeKind,
    LanguageKind, RestoreFileOp, RestorePlan, Result,
};
use crate::vault::Vault;
use similar::{DiffOp, TextDiff};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
pub(crate) mod file_write;
#[cfg(any(unix, test))]
mod mount_guard;
mod object_guard;
mod review;
mod slice_guard;
/// Options for `cosveil restore`.
#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub repo_root: PathBuf,
    pub shadow_dir: PathBuf,
    /// When `false` (default), compute and preview diff without touching original repo.
    pub apply: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RawShadowChange {
    Modified(String),
    Added(String),
    Deleted(String),
    Renamed { old_path: String, new_path: String },
}

/// Plan (and optionally apply) a reverse-mapped restore from a shadow workspace.
pub fn run_restore(opts: &RestoreOptions) -> Result<RestorePlan> {
    run_restore_with_force(opts, false)
}

/// Plan (and optionally apply) a reverse-mapped restore, optionally bypassing original-repo
/// conflict checks when `force == true`.
pub fn run_restore_with_force(opts: &RestoreOptions, force: bool) -> Result<RestorePlan> {
    restore_with_patch(opts, force, None, None)
}

pub(crate) fn restore_with_patch(
    opts: &RestoreOptions,
    force: bool,
    sections: Option<&[crate::ingest::patch::Section]>,
    expect_plan: Option<&str>,
) -> Result<RestorePlan> {
    if !is_initialized(&opts.repo_root) {
        return Err(CosveilError::NotInitialized(opts.repo_root.clone()));
    }
    if !opts.shadow_dir.is_dir() {
        return Err(CosveilError::Config(format!(
            "shadow directory '{}' does not exist",
            opts.shadow_dir.display()
        )));
    }

    verify_cosveil_dir_not_symlinked(&opts.repo_root)?;
    if is_symlink_or_reparse(&opts.shadow_dir)? {
        return Err(CosveilError::Config("linked shadow directory".into()));
    }
    validate_shadow_git(&opts.shadow_dir, &IsolatedGitEnv::new()?)?;
    let config = Config::load(&opts.repo_root)?;
    let vault = Vault::load(&opts.repo_root)?;
    let state_store = ShadowStateStore::load(&opts.repo_root)?;
    let export_state = state_store
        .find_for_shadow(&opts.shadow_dir)
        .ok_or_else(|| {
            CosveilError::Config(format!(
                "no recorded shadow export state for '{}' in .cosveil/shadow-state.json",
                opts.shadow_dir.display()
            ))
        })?
        .clone();

    let baseline_commit = export_state.baseline_commit.clone();
    let record_for = |shadow: &str| {
        export_state
            .original_for_shadow(shadow)
            .and_then(|p| export_state.files_by_original.get(p))
    };
    slice_guard::verify_skeletons(&opts.shadow_dir, &export_state)?;
    let staged = sections
        .map(|s| crate::ingest::stage(&opts.shadow_dir, &export_state, s))
        .transpose()?;
    let mut original_before = BTreeMap::new();
    let raw_changes = if let Some(staged) = &staged {
        let mut changes = Vec::new();
        let shadow = fs::canonicalize(&opts.shadow_dir)?;
        let repo = fs::canonicalize(&opts.repo_root)?;
        for (name, image) in staged {
            let recorded = record_for(name);
            let orig = mapper::reverse_map_file_path(name, &vault, Some(&export_state));
            let path = crate::ingest::target(&repo, &orig)?;
            if path.starts_with(&shadow)
                || LanguageKind::from_path(Path::new(&orig)) == LanguageKind::Binary
            {
                return Err(CosveilError::Config(
                    "unsafe or non-text ingest destination".into(),
                ));
            }
            if let (Some(rec), Some(after)) = (recorded, &image.after) {
                if sha256_hex(after) == rec.shadow_sha256 {
                    // Returning the shadow to its baseline is allowed, but authorizes
                    // no original-side read, conflict or write (including under --force).
                    continue;
                }
            }
            let exists = crate::ingest::regular(&path)?.is_some();
            if recorded.is_some() != exists
                || (recorded.is_none() && export_state.files_by_original.contains_key(&orig))
            {
                return Err(CosveilError::Config(
                    "ingest refuses a missing original or an addition over an existing original"
                        .into(),
                ));
            }
            original_before.insert(
                orig,
                if exists {
                    Some(fs::read(&path).map_err(|e| CosveilError::io(&path, e))?)
                } else {
                    None
                },
            );
            match (recorded, &image.after) {
                (Some(_), Some(_)) => changes.push(RawShadowChange::Modified(name.clone())),
                (Some(_), None) => changes.push(RawShadowChange::Deleted(name.clone())),
                (None, Some(_)) => changes.push(RawShadowChange::Added(name.clone())),
                (None, None) => {
                    return Err(CosveilError::Config(
                        "cannot ingest deletion of an unexported shadow file".into(),
                    ))
                }
            }
        }
        changes
    } else {
        collect_shadow_changes(&opts.shadow_dir, &baseline_commit)?
    };
    let read_shadow = |name: &str, path: &Path| -> Result<Vec<u8>> {
        match &staged {
            Some(images) => images
                .get(name)
                .and_then(|i| i.after.clone())
                .ok_or_else(|| CosveilError::Config("missing staged patch image".into())),
            None => fs::read(path).map_err(|e| CosveilError::io(path, e)),
        }
    };
    let read_original = |name: &str, path: &Path| -> std::io::Result<Vec<u8>> {
        match original_before.get(name) {
            Some(Some(bytes)) => Ok(bytes.clone()),
            _ => fs::read(path),
        }
    };
    // Slice collisions are reviewable, never overridable. Only eligible changes
    // reach the planner; inventory, skeleton and ancestry violations still abort.
    let (raw_changes, mut fatal_conflicts) = if export_state.sliced {
        slice_guard::verify_changes(&opts.repo_root, &export_state, &vault, raw_changes)?
    } else {
        (raw_changes, Vec::new())
    };
    let destination_preimage = |path: &Path| {
        if export_state.sliced {
            // Only vacancy was authorized. Even if someone creates this file
            // after preflight, don't read it; publication remains create-only.
            Ok(review::Occupied::Vacant)
        } else {
            review::read_occupied(path)
        }
    };

    let mut operations: Vec<RestoreFileOp> = Vec::new();
    // Existing originals, hashed from the very buffers used to build the plan.
    let mut before = BTreeMap::new();
    let mut conflicts: Vec<ConflictItem> = Vec::new();
    let mut identity = DestinationIdentity::new(&opts.repo_root);
    let mut opaque = slice_guard::ReservedNames::new(
        export_state
            .files_by_original
            .values()
            .filter(|r| r.is_binary)
            .map(|r| r.original_path.as_str()),
    );
    let mut reject_opaque_destination = |name: &str, fs: &mut DestinationIdentity| -> Result<()> {
        if opaque.overlaps(name, fs)? {
            return Err(opaque_target(name));
        }
        Ok(())
    };

    for change in raw_changes {
        match change {
            RawShadowChange::Modified(shadow_rel) => {
                let orig_rel =
                    mapper::reverse_map_file_path(&shadow_rel, &vault, Some(&export_state));
                let safe_orig_rel = validate_safe_restore_target(&orig_rel)?;
                let orig_abs = safe_join(&opts.repo_root, &safe_orig_rel)?;
                let shadow_abs = safe_join(&opts.shadow_dir, Path::new(&shadow_rel))?;

                let curr_shadow_bytes = read_shadow(&shadow_rel, &shadow_abs)?;
                if let Some(rec) = record_for(&shadow_rel) {
                    if staged.is_none() && sha256_hex(&curr_shadow_bytes) == rec.shadow_sha256 {
                        continue;
                    }
                    if rec.is_binary {
                        return Err(opaque_target(&orig_rel));
                    }
                }
                reject_opaque_destination(&orig_rel, &mut identity)?;
                // Conflict check against recorded export-time SHA-256
                let orig_bytes = match read_original(&orig_rel, &orig_abs) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        conflicts.push(ConflictItem {
                            original_rel_path: orig_rel.clone(),
                            shadow_rel_path: shadow_rel.clone(),
                            reason: "original file was deleted locally since export".to_string(),
                        });
                        continue;
                    }
                    Err(e) => return Err(CosveilError::io(&orig_abs, e)),
                };

                let current_sha = before
                    .entry(orig_rel.clone())
                    .or_insert_with(|| sha256_hex(&orig_bytes));
                if let Some(rec) = export_state.files_by_original.get(&orig_rel) {
                    if *current_sha != rec.original_sha256 {
                        conflicts.push(ConflictItem {
                            original_rel_path: orig_rel.clone(),
                            shadow_rel_path: shadow_rel.clone(),
                            reason: format!(
                                "original file '{}' was modified locally since export",
                                orig_rel
                            ),
                        });
                    }
                }

                let base_shadow_bytes =
                    git_show_blob(&opts.shadow_dir, &baseline_commit, &shadow_rel)?;

                let kind = LanguageKind::from_path(Path::new(&orig_rel));
                let decoded_orig = if kind == LanguageKind::Binary {
                    None
                } else {
                    decode_text_with_encoding(&orig_bytes)
                };
                let decoded_curr = if kind == LanguageKind::Binary {
                    None
                } else {
                    decode_text_utf8_or_utf16(&curr_shadow_bytes)
                };
                let is_bin = decoded_orig.is_none() || decoded_curr.is_none();
                if staged.is_some() && is_bin {
                    return Err(opaque_target(&orig_rel));
                }

                let (new_bytes, unified_diff) = if is_bin {
                    (
                        curr_shadow_bytes,
                        format!("Binary file {} modified\n", orig_rel),
                    )
                } else {
                    let (orig_str, orig_enc) = decoded_orig.unwrap();
                    let base_str =
                        decode_text_utf8_or_utf16(&base_shadow_bytes).unwrap_or_else(|| {
                            String::from_utf8_lossy(&base_shadow_bytes).into_owned()
                        });
                    let curr_str = decoded_curr.unwrap();
                    let merged = match surgical_merge_text(
                        &orig_str,
                        &base_str,
                        &curr_str,
                        Path::new(&orig_rel),
                        kind,
                        &export_state,
                        &vault,
                        &config,
                    ) {
                        Ok(m) => m,
                        Err(reason) => {
                            fatal_conflicts.push(ConflictItem {
                                original_rel_path: orig_rel.clone(),
                                shadow_rel_path: shadow_rel.clone(),
                                reason,
                            });
                            continue;
                        }
                    };
                    if merged == orig_str {
                        // Pure no-op after reverse mapping (e.g. git autocrlf artifact)
                        continue;
                    }
                    let diff = make_unified_diff(&orig_rel, &orig_rel, &orig_str, &merged);
                    (encode_text_with_encoding(&merged, orig_enc), diff)
                };

                operations.push(RestoreFileOp {
                    kind: FileChangeKind::Modified,
                    shadow_rel_path: shadow_rel,
                    original_rel_path: orig_rel,
                    unified_diff,
                    new_content: Some(new_bytes),
                    is_binary: is_bin,
                });
            }

            RawShadowChange::Added(shadow_rel) => {
                let orig_rel =
                    mapper::reverse_map_file_path(&shadow_rel, &vault, Some(&export_state));
                let safe_orig_rel = validate_safe_restore_target(&orig_rel)?;
                let orig_abs = review::destination(&opts.repo_root, &safe_orig_rel)?;
                let shadow_abs = safe_join(&opts.shadow_dir, Path::new(&shadow_rel))?;
                reject_opaque_destination(&orig_rel, &mut identity)?;

                let occupied = match destination_preimage(&orig_abs)? {
                    review::Occupied::NonRegular => {
                        fatal_conflicts
                            .push(review::blocked_destination(orig_rel, shadow_rel, None));
                        continue;
                    }
                    review::Occupied::Regular(bytes) => Some(bytes),
                    review::Occupied::Vacant => None,
                };
                if let Some(bytes) = &occupied {
                    before.insert(orig_rel.clone(), sha256_hex(bytes));
                    conflicts.push(ConflictItem {
                        original_rel_path: orig_rel.clone(),
                        shadow_rel_path: shadow_rel.clone(),
                        reason: format!(
                            "cannot create '{}': file already exists in original repository",
                            orig_rel
                        ),
                    });
                }

                let curr_shadow_bytes = read_shadow(&shadow_rel, &shadow_abs)?;
                let kind = LanguageKind::from_path(Path::new(&orig_rel));
                let decoded_curr = if kind == LanguageKind::Binary {
                    None
                } else {
                    decode_text_with_encoding(&curr_shadow_bytes)
                };
                let is_bin = decoded_curr.is_none();

                let (new_bytes, text) = if let Some((curr_str, curr_enc)) = decoded_curr {
                    let restored = mapper::reverse_map_content(
                        &curr_str,
                        Path::new(&orig_rel),
                        kind,
                        export_state.level,
                        &vault,
                        &config,
                    );
                    (
                        encode_text_with_encoding(&restored, curr_enc),
                        Some(restored),
                    )
                } else {
                    (curr_shadow_bytes, None)
                };
                let unified_diff = review::addition_diff(
                    &orig_rel,
                    occupied.as_deref(),
                    &new_bytes,
                    text.as_deref(),
                );

                operations.push(RestoreFileOp {
                    kind: FileChangeKind::Added,
                    shadow_rel_path: shadow_rel,
                    original_rel_path: orig_rel,
                    unified_diff,
                    new_content: Some(new_bytes),
                    is_binary: is_bin,
                });
            }

            RawShadowChange::Deleted(shadow_rel) => {
                let orig_rel =
                    mapper::reverse_map_file_path(&shadow_rel, &vault, Some(&export_state));
                let safe_orig_rel = validate_safe_restore_target(&orig_rel)?;
                let orig_abs = safe_join(&opts.repo_root, &safe_orig_rel)?;
                if !record_for(&shadow_rel).map_or(false, |r| r.is_binary) {
                    reject_opaque_destination(&orig_rel, &mut identity)?;
                }

                let mut old_text = String::new();
                let mut is_bin =
                    LanguageKind::from_path(Path::new(&orig_rel)) == LanguageKind::Binary;

                if orig_abs.is_file() {
                    let orig_bytes = read_original(&orig_rel, &orig_abs)
                        .map_err(|e| CosveilError::io(&orig_abs, e))?;
                    let current_sha = before
                        .entry(orig_rel.clone())
                        .or_insert_with(|| sha256_hex(&orig_bytes));
                    if let Some(rec) = export_state.files_by_original.get(&orig_rel) {
                        if *current_sha != rec.original_sha256 {
                            conflicts.push(ConflictItem {
                                original_rel_path: orig_rel.clone(),
                                shadow_rel_path: shadow_rel.clone(),
                                reason: format!(
                                    "cannot delete '{}': file was modified locally since export",
                                    orig_rel
                                ),
                            });
                        }
                    }
                    if !is_bin {
                        match decode_text_utf8_or_utf16(&orig_bytes) {
                            Some(text) => old_text = text,
                            None => is_bin = true,
                        }
                    }
                }

                let unified_diff = if is_bin {
                    format!("Binary file {} deleted\n", orig_rel)
                } else {
                    make_unified_diff(&orig_rel, "/dev/null", &old_text, "")
                };

                operations.push(RestoreFileOp {
                    kind: FileChangeKind::Deleted,
                    shadow_rel_path: shadow_rel,
                    original_rel_path: orig_rel,
                    unified_diff,
                    new_content: None,
                    is_binary: is_bin,
                });
            }

            RawShadowChange::Renamed { old_path, new_path } => {
                let from_orig =
                    mapper::reverse_map_file_path(&old_path, &vault, Some(&export_state));
                let to_orig = mapper::reverse_map_file_path(&new_path, &vault, Some(&export_state));

                let safe_from_rel = validate_safe_restore_target(&from_orig)?;
                let safe_to_rel = validate_safe_restore_target(&to_orig)?;
                let from_abs = safe_join(&opts.repo_root, &safe_from_rel)?;
                let to_abs = review::destination(&opts.repo_root, &safe_to_rel)?;
                let shadow_new_abs = safe_join(&opts.shadow_dir, Path::new(&new_path))?;
                reject_opaque_destination(&to_orig, &mut identity)?;
                if !record_for(&old_path).map_or(false, |r| r.is_binary) {
                    reject_opaque_destination(&from_orig, &mut identity)?;
                }

                // A missing or drifted source must not mask a fatal destination.
                if to_orig != from_orig {
                    match destination_preimage(&to_abs)? {
                        review::Occupied::NonRegular => {
                            fatal_conflicts.push(review::blocked_destination(
                                to_orig,
                                new_path,
                                Some(&from_orig),
                            ));
                            continue;
                        }
                        review::Occupied::Regular(bytes) => {
                            before.insert(to_orig.clone(), sha256_hex(&bytes));
                            conflicts.push(ConflictItem {
                                original_rel_path: to_orig.clone(),
                                shadow_rel_path: new_path.clone(),
                                reason: format!(
                                    "cannot rename '{}' to '{}': destination already exists",
                                    from_orig, to_orig
                                ),
                            });
                        }
                        review::Occupied::Vacant => {}
                    }
                }

                let orig_bytes = match fs::read(&from_abs) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        conflicts.push(ConflictItem {
                            original_rel_path: from_orig.clone(),
                            shadow_rel_path: old_path.clone(),
                            reason: format!(
                                "cannot rename '{}': source file missing in original repository",
                                from_orig
                            ),
                        });
                        continue;
                    }
                    Err(e) => return Err(CosveilError::io(&from_abs, e)),
                };

                let current_sha = before
                    .entry(from_orig.clone())
                    .or_insert_with(|| sha256_hex(&orig_bytes));
                if let Some(rec) = export_state.files_by_original.get(&from_orig) {
                    if *current_sha != rec.original_sha256 {
                        conflicts.push(ConflictItem {
                            original_rel_path: from_orig.clone(),
                            shadow_rel_path: old_path.clone(),
                            reason: format!(
                                "cannot rename '{}': source file was modified locally since export",
                                from_orig
                            ),
                        });
                    }
                }

                let curr_shadow_bytes =
                    fs::read(&shadow_new_abs).map_err(|e| CosveilError::io(&shadow_new_abs, e))?;
                if let Some(rec) = record_for(&old_path).filter(|r| r.is_binary) {
                    if sha256_hex(&curr_shadow_bytes) != rec.shadow_sha256 {
                        return Err(opaque_target(&from_orig));
                    }
                    // A pure move carries the actual original bytes, not a stale shadow.
                    operations.push(RestoreFileOp {
                        kind: FileChangeKind::Renamed {
                            from_shadow: old_path,
                            from_original: from_orig.clone(),
                        },
                        shadow_rel_path: new_path,
                        unified_diff: format!("Binary file renamed {} -> {}\n", from_orig, to_orig),
                        original_rel_path: to_orig,
                        new_content: Some(orig_bytes),
                        is_binary: true,
                    });
                    continue;
                }
                let base_shadow_bytes =
                    git_show_blob(&opts.shadow_dir, &baseline_commit, &old_path)?;

                let kind = LanguageKind::from_path(Path::new(&to_orig));
                let decoded_orig = if kind == LanguageKind::Binary {
                    None
                } else {
                    decode_text_with_encoding(&orig_bytes)
                };
                let decoded_curr = if kind == LanguageKind::Binary {
                    None
                } else {
                    decode_text_utf8_or_utf16(&curr_shadow_bytes)
                };
                let is_bin = decoded_orig.is_none() || decoded_curr.is_none();

                let (new_bytes, unified_diff) = if is_bin {
                    (
                        curr_shadow_bytes,
                        format!("Binary file renamed {} -> {}\n", from_orig, to_orig),
                    )
                } else {
                    let (orig_str, orig_enc) = decoded_orig.unwrap();
                    let base_str =
                        decode_text_utf8_or_utf16(&base_shadow_bytes).unwrap_or_else(|| {
                            String::from_utf8_lossy(&base_shadow_bytes).into_owned()
                        });
                    let curr_str = decoded_curr.unwrap();
                    let merged = match surgical_merge_text(
                        &orig_str,
                        &base_str,
                        &curr_str,
                        Path::new(&to_orig),
                        kind,
                        &export_state,
                        &vault,
                        &config,
                    ) {
                        Ok(m) => m,
                        Err(reason) => {
                            fatal_conflicts.push(ConflictItem {
                                original_rel_path: to_orig.clone(),
                                shadow_rel_path: new_path.clone(),
                                reason,
                            });
                            continue;
                        }
                    };
                    let diff = make_unified_diff(&from_orig, &to_orig, &orig_str, &merged);
                    (encode_text_with_encoding(&merged, orig_enc), diff)
                };

                operations.push(RestoreFileOp {
                    kind: FileChangeKind::Renamed {
                        from_shadow: old_path,
                        from_original: from_orig,
                    },
                    shadow_rel_path: new_path,
                    original_rel_path: to_orig,
                    unified_diff,
                    new_content: Some(new_bytes),
                    is_binary: is_bin,
                });
            }
        }
    }

    // E3: Index ALL planned destinations & rename sources by filesystem identity (case-folded
    // on Windows) and unconditionally reject duplicate destinations or incompatible
    // write/delete/rename operations EVEN when `force == true`.
    detect_planned_operation_collisions(&operations, &mut fatal_conflicts, |p| identity.key(p))?;
    conflicts.extend(fatal_conflicts.iter().cloned());

    let plan_digest = review::digest(
        &baseline_commit,
        force,
        &conflicts,
        &operations,
        &before,
        staged.as_ref(),
    )?;
    if let Some(expected) = expect_plan {
        if !opts.apply || expected != plan_digest {
            return Err(CosveilError::Config(
                "reviewed plan changed; preview again before applying. No changes were written."
                    .into(),
            ));
        }
    }
    if !opts.apply {
        return Ok(RestorePlan {
            shadow_dir: opts.shadow_dir.clone(),
            original_repo: opts.repo_root.clone(),
            baseline_commit,
            plan_digest,
            operations,
            conflicts,
            applied: false,
        });
    }

    // Strict atomic guards:
    // 1. Unconditional fatal conflicts (duplicate destinations, incompatible ops, ambiguous
    //    redacted comment overwrites) abort with ZERO writes EVEN if `force == true`.
    if !fatal_conflicts.is_empty() {
        return Err(CosveilError::Conflict(fatal_conflicts));
    }
    // 2. Local original-repo modification conflicts abort with ZERO writes unless `force == true`.
    if !force && !conflicts.is_empty() {
        return Err(CosveilError::Conflict(conflicts));
    }

    if let Some(images) = staged {
        crate::ingest::publish(opts, &images, &operations, &original_before)?;
        return Ok(RestorePlan {
            shadow_dir: opts.shadow_dir.clone(),
            original_repo: opts.repo_root.clone(),
            baseline_commit,
            plan_digest,
            operations,
            conflicts,
            applied: true,
        });
    }

    // Carry reviewed existence and slice policy through publication. An
    // absent destination never authorizes a later clobber merely because force was set.
    let addition = |name: &str| {
        if !force || export_state.sliced {
            file_write::Destination::New
        } else if expect_plan.is_none() {
            file_write::Destination::Either
        } else if before.contains_key(name) {
            file_write::Destination::Existing
        } else {
            file_write::Destination::New
        }
    };
    // Apply all operations cleanly to the original repository (NEVER touching original `.git`!)
    for op in &operations {
        match &op.kind {
            FileChangeKind::Modified | FileChangeKind::Added => {
                let safe_rel = validate_safe_restore_target(&op.original_rel_path)?;
                let target = safe_join(&opts.repo_root, &safe_rel)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| CosveilError::io(parent, e))?;
                }
                if let Some(ref bytes) = op.new_content {
                    let mode = if matches!(op.kind, FileChangeKind::Modified) {
                        file_write::Destination::Existing
                    } else {
                        addition(&op.original_rel_path)
                    };
                    file_write::publish(&target, bytes, mode)
                        .map_err(|e| CosveilError::io(&target, e))?;
                }
            }
            FileChangeKind::Deleted => {
                let safe_rel = validate_safe_restore_target(&op.original_rel_path)?;
                let target = safe_join(&opts.repo_root, &safe_rel)?;
                if target.is_file() {
                    fs::remove_file(&target).map_err(|e| CosveilError::io(&target, e))?;
                }
            }
            FileChangeKind::Renamed { from_original, .. } => {
                let safe_new = validate_safe_restore_target(&op.original_rel_path)?;
                let safe_old = validate_safe_restore_target(from_original)?;
                let new_target = safe_join(&opts.repo_root, &safe_new)?;
                if let Some(parent) = new_target.parent() {
                    fs::create_dir_all(parent).map_err(|e| CosveilError::io(parent, e))?;
                }
                if let Some(ref bytes) = op.new_content {
                    let mode = if from_original == &op.original_rel_path {
                        file_write::Destination::Existing
                    } else {
                        addition(&op.original_rel_path)
                    };
                    file_write::publish(&new_target, bytes, mode)
                        .map_err(|e| CosveilError::io(&new_target, e))?;
                }
                if from_original != &op.original_rel_path {
                    let old_target = safe_join(&opts.repo_root, &safe_old)?;
                    if old_target.is_file() {
                        fs::remove_file(&old_target)
                            .map_err(|e| CosveilError::io(&old_target, e))?;
                    }
                }
            }
        }
    }

    Ok(RestorePlan {
        shadow_dir: opts.shadow_dir.clone(),
        original_repo: opts.repo_root.clone(),
        baseline_commit,
        plan_digest,
        operations,
        conflicts,
        applied: true,
    })
}

pub(crate) fn opaque_target(name: &str) -> CosveilError {
    CosveilError::Config(format!(
        "refusing to patch or overwrite opaque binary file '{}'",
        name
    ))
}

/// Public machine report: never serialize new_content (which can contain private binary data).
pub(crate) fn plan_json(plan: &RestorePlan) -> serde_json::Value {
    let operations: Vec<_> = plan
        .operations
        .iter()
        .map(|op| {
            serde_json::json!({
                "kind": op.kind, "shadow_rel_path": op.shadow_rel_path,
                "original_rel_path": op.original_rel_path, "unified_diff": op.unified_diff
            })
        })
        .collect();
    serde_json::json!({"applied": plan.applied, "baseline_commit": plan.baseline_commit, "plan_digest": plan.plan_digest,
        "operations": operations, "conflicts": plan.conflicts})
}

/// Format a human-readable summary and unified diff preview for a [`RestorePlan`].
pub fn format_restore_plan(plan: &RestorePlan) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "CoSVeil restore ({}) — {} operation(s), {} conflict(s)\n",
        if plan.applied { "applied" } else { "dry-run" },
        plan.operations.len(),
        plan.conflicts.len()
    ));

    if !plan.conflicts.is_empty() {
        out.push_str("\nConflicts:\n");
        for c in &plan.conflicts {
            out.push_str(&format!(
                "  CONFLICT: {} (shadow: {}) — {}\n",
                c.original_rel_path, c.shadow_rel_path, c.reason
            ));
        }
    }

    for op in &plan.operations {
        match &op.kind {
            FileChangeKind::Modified => {
                out.push_str(&format!("\nMODIFIED {}\n", op.original_rel_path));
            }
            FileChangeKind::Added => {
                out.push_str(&format!("\nADDED {}\n", op.original_rel_path));
            }
            FileChangeKind::Deleted => {
                out.push_str(&format!("\nDELETED {}\n", op.original_rel_path));
            }
            FileChangeKind::Renamed { from_original, .. } => {
                out.push_str(&format!(
                    "\nRENAMED {} -> {}\n",
                    from_original, op.original_rel_path
                ));
            }
        }
        if !op.unified_diff.is_empty() {
            out.push_str(&op.unified_diff);
            if !op.unified_diff.ends_with('\n') {
                out.push('\n');
            }
        }
    }

    out
}

fn is_meta_path(rel_posix: &str) -> bool {
    rel_posix
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case(".git") || seg.eq_ignore_ascii_case(COSVEIL_DIR))
}

/// Strictly validate that a restore target relative path is safe to write/delete inside `repo_root`:
/// - Non-empty
/// - Only `Component::Normal` segments (no `..`, no root `/`, no Windows drive prefix `C:`)
/// - Contains NO `.git` or `.cosveil` segment at any nesting depth.
pub(crate) fn validate_safe_restore_target(rel_posix: &str) -> Result<PathBuf> {
    if rel_posix.is_empty() || is_meta_path(rel_posix) {
        return Err(CosveilError::Config(format!(
            "refusing unsafe restore target path '{}'",
            rel_posix
        )));
    }
    let rel = Path::new(rel_posix);
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(part) => {
                let s = part.to_string_lossy();
                #[cfg(windows)]
                if s.contains(':') || s.ends_with('.') || s.ends_with(' ') {
                    return Err(CosveilError::Config(format!(
                        "refusing ambiguous Windows restore path '{}'",
                        rel_posix
                    )));
                }
                if s.eq_ignore_ascii_case(".git") || s.eq_ignore_ascii_case(COSVEIL_DIR) {
                    return Err(CosveilError::Config(format!(
                        "refusing to touch metadata path '{}'",
                        rel_posix
                    )));
                }
                clean.push(part);
            }
            _ => {
                return Err(CosveilError::Config(format!(
                    "refusing path traversal or non-relative restore target '{}'",
                    rel_posix
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(CosveilError::Config(
            "refusing empty restore target path".to_string(),
        ));
    }
    Ok(clean)
}

pub(crate) fn safe_join(root: &Path, rel: &Path) -> Result<PathBuf> {
    let mut path = root.to_owned();
    for part in rel.components() {
        if !matches!(part, std::path::Component::Normal(_)) {
            return Err(CosveilError::Config(
                "unsafe non-relative restore path".into(),
            ));
        }
        path.push(part);
        if is_symlink_or_reparse(&path)? {
            return Err(CosveilError::Config(format!(
                "refusing linked restore path '{}'",
                path.display()
            )));
        }
    }
    Ok(path)
}

/// Inspect the actual destination directories, not the OS or the shadow filesystem.
struct DestinationIdentity<'a> {
    root: &'a Path,
    sensitive: BTreeMap<PathBuf, bool>,
    entries: object_guard::Entries,
}

impl<'a> DestinationIdentity<'a> {
    fn new(root: &'a Path) -> Self {
        Self {
            root,
            sensitive: BTreeMap::new(),
            entries: object_guard::Entries::default(),
        }
    }

    fn sensitivity(&mut self, dir: &Path, inherited: bool) -> Result<bool> {
        if let Some(&mode) = self.sensitive.get(dir) {
            return Ok(mode);
        }
        let mode = probe_case_sensitivity(dir, inherited)?;
        self.sensitive.insert(dir.to_owned(), mode);
        Ok(mode)
    }

    fn key(&mut self, rel: &str) -> Result<String> {
        let mut dir = self.root.to_owned();
        let mut parts = Vec::new();
        let mut inherited = false;
        for part in rel.split('/') {
            let sensitive = self.sensitivity(&dir, inherited)?;
            parts.push(case_key(part, sensitive));
            dir.push(part);
            inherited = sensitive;
        }
        Ok(parts.join("/"))
    }

    // Compare a recorded name to a validated prospective destination on its
    // actual filesystem. Never follow a historical omitted path to probe casing.
    fn overlapping(&mut self, dest: &str, recorded: &str) -> Result<bool> {
        let mut dir = self.root.to_owned();
        let mut sensitive = false;
        for (a, b) in dest.split('/').zip(recorded.split('/')) {
            sensitive = self.sensitivity(&dir, sensitive)?;
            if case_key(a, sensitive) != case_key(b, sensitive) {
                return Ok(false);
            }
            dir.push(a);
        }
        Ok(true)
    }
}

fn case_key(name: &str, sensitive: bool) -> String {
    if sensitive {
        name.to_owned()
    } else {
        name.to_uppercase().to_lowercase()
    }
}

/// Read-only probe: change an ASCII letter in an observed directory entry and ask
/// the filesystem whether that spelling exists. Distinct listed spellings prove a
/// sensitive directory. An empty/unprobeable existing directory is treated
/// conservatively; a not-yet-created directory inherits its parent's behavior.
fn probe_case_sensitivity(dir: &Path, inherited: bool) -> Result<bool> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(inherited),
        Err(e) => return Err(CosveilError::io(dir, e)),
    };
    let mut names = BTreeSet::new();
    for entry in entries {
        if let Ok(name) = entry
            .map_err(|e| CosveilError::io(dir, e))?
            .file_name()
            .into_string()
        {
            names.insert(name);
        }
    }
    for name in &names {
        if let Some(i) = name.bytes().position(|b| b.is_ascii_alphabetic()) {
            let mut alt = name.clone();
            let flipped = (name.as_bytes()[i] ^ 0x20) as char;
            alt.replace_range(i..i + 1, &flipped.to_string());
            if names.contains(&alt) {
                return Ok(true);
            }
            return match fs::symlink_metadata(dir.join(&alt)) {
                Ok(_) => Ok(false),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
                Err(e) => Err(CosveilError::io(dir, e)),
            };
        }
    }
    Ok(false)
}

/// E3: Detect duplicate destinations and incompatible write/delete/rename operations across
/// all planned restore operations BEFORE any filesystem write occurs.
fn detect_planned_operation_collisions(
    operations: &[RestoreFileOp],
    fatal_conflicts: &mut Vec<ConflictItem>,
    mut fs_rel_key: impl FnMut(&str) -> Result<String>,
) -> Result<()> {
    let mut by_dest: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, op) in operations.iter().enumerate() {
        let key = fs_rel_key(&op.original_rel_path)?;
        by_dest.entry(key).or_default().push(idx);
    }

    for (key, indices) in &by_dest {
        for (offset, _) in key.match_indices('/') {
            if let Some(ancestors) = by_dest.get(&key[..offset]) {
                let file = &operations[ancestors[0]];
                let child = &operations[indices[0]];
                fatal_conflicts.push(ConflictItem {
                    original_rel_path: child.original_rel_path.clone(),
                    shadow_rel_path: format!("{}, {}", file.shadow_rel_path, child.shadow_rel_path),
                    reason: "incompatible file and directory destinations".into(),
                });
            }
        }
    }
    for indices in by_dest.values() {
        if indices.len() > 1 {
            let shadow_names: Vec<&str> = indices
                .iter()
                .map(|&i| operations[i].shadow_rel_path.as_str())
                .collect();
            let orig_dest = operations[indices[0]].original_rel_path.clone();
            fatal_conflicts.push(ConflictItem {
                original_rel_path: orig_dest.clone(),
                shadow_rel_path: shadow_names.join(", "),
                reason: format!(
                    "multiple shadow paths ({}) resolve to the same original destination '{}'",
                    shadow_names.join(", "),
                    orig_dest
                ),
            });
        }
    }

    // Also detect incompatible rename-source vs write/delete/rename operations targeting the
    // same filesystem path (e.g. op A renames `X -> Y` while op B also modifies/deletes/writes `X`).
    let mut rename_sources: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, op) in operations.iter().enumerate() {
        if let FileChangeKind::Renamed {
            ref from_original,
            ref from_shadow,
        } = op.kind
        {
            let src_key = fs_rel_key(from_original)?;
            if from_original != &op.original_rel_path
                && src_key == fs_rel_key(&op.original_rel_path)?
            {
                fatal_conflicts.push(ConflictItem {
                    original_rel_path: op.original_rel_path.clone(),
                    shadow_rel_path: format!("{}, {}", from_shadow, op.shadow_rel_path),
                    reason: "case-only rename aliases its source on the destination filesystem"
                        .into(),
                });
            }
            rename_sources.entry(src_key).or_default().push(idx);
        }
    }

    for (src_key, src_indices) in &rename_sources {
        if src_indices.len() > 1 {
            let shadow_names: Vec<&str> = src_indices
                .iter()
                .map(|&i| operations[i].shadow_rel_path.as_str())
                .collect();
            let from_orig = match &operations[src_indices[0]].kind {
                FileChangeKind::Renamed { from_original, .. } => from_original.clone(),
                _ => operations[src_indices[0]].original_rel_path.clone(),
            };
            fatal_conflicts.push(ConflictItem {
                original_rel_path: from_orig.clone(),
                shadow_rel_path: shadow_names.join(", "),
                reason: format!(
                    "multiple shadow renames ({}) conflict on source '{}'",
                    shadow_names.join(", "),
                    from_orig
                ),
            });
        }
        if let Some(dest_indices) = by_dest.get(src_key) {
            for &s_idx in src_indices {
                for &d_idx in dest_indices {
                    if s_idx == d_idx {
                        continue;
                    }
                    let op_s = &operations[s_idx];
                    let op_d = &operations[d_idx];
                    fatal_conflicts.push(ConflictItem {
                        original_rel_path: op_d.original_rel_path.clone(),
                        shadow_rel_path: format!(
                            "{}, {}",
                            op_s.shadow_rel_path, op_d.shadow_rel_path
                        ),
                        reason: format!(
                            "incompatible restore operations between shadow paths '{}' and '{}' on original path '{}'",
                            op_s.shadow_rel_path, op_d.shadow_rel_path, op_d.original_rel_path
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Execute `git` inside `shadow_dir` with full environment & config isolation (S9)
/// compatible with Windows Git 2.30.0+, and return raw stdout bytes.
fn run_git_bytes(shadow_dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let iso = IsolatedGitEnv::new()?;
    let output = iso
        .command(shadow_dir)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args(args)
        .output()
        .map_err(|e| CosveilError::Git(format!("failed to invoke git: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CosveilError::Git(format!(
            "git {:?} failed (exit {:?}): {}",
            args,
            output.status.code(),
            stderr.trim()
        )));
    }
    Ok(output.stdout)
}

/// Retrieve exact raw bytes of `shadow_rel_posix` at `baseline_commit`.
fn git_show_blob(shadow_dir: &Path, baseline_commit: &str, shadow_rel: &str) -> Result<Vec<u8>> {
    let spec = format!("{}:{}", baseline_commit, shadow_rel);
    run_git_bytes(shadow_dir, &["show", &spec])
}

/// Collect ALL committed, staged, unstaged, and untracked changes in `shadow_dir` since
/// `baseline_commit`, pairing uncommitted deletes+adds with high similarity as renames.
fn collect_shadow_changes(
    shadow_dir: &Path,
    baseline_commit: &str,
) -> Result<Vec<RawShadowChange>> {
    // 1. Tracked/staged/committed changes vs baseline_commit (using `-z` for lossless Windows paths)
    let diff_out = run_git_bytes(
        shadow_dir,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "-M",
            "--name-status",
            "-z",
            baseline_commit,
        ],
    )?;

    let mut tracked_changes: Vec<RawShadowChange> = Vec::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();

    let fields: Vec<String> = diff_out
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();

    let mut idx = 0usize;
    while idx < fields.len() {
        let status = &fields[idx];
        idx += 1;

        if status.starts_with('R') || status.starts_with('C') {
            if idx + 1 >= fields.len() {
                break;
            }
            let old_p = normalize_rel_path(Path::new(&fields[idx]));
            let new_p = normalize_rel_path(Path::new(&fields[idx + 1]));
            idx += 2;
            if is_meta_path(&old_p) || is_meta_path(&new_p) {
                continue;
            }
            seen_paths.insert(new_p.clone());
            if status.starts_with('R') {
                tracked_changes.push(RawShadowChange::Renamed {
                    old_path: old_p,
                    new_path: new_p,
                });
            } else {
                tracked_changes.push(RawShadowChange::Added(new_p));
            }
        } else {
            if idx >= fields.len() {
                break;
            }
            let p = normalize_rel_path(Path::new(&fields[idx]));
            idx += 1;
            if is_meta_path(&p) {
                continue;
            }
            seen_paths.insert(p.clone());
            let first_ch = status.chars().next().unwrap_or('M');
            match first_ch {
                'A' => tracked_changes.push(RawShadowChange::Added(p)),
                'D' => tracked_changes.push(RawShadowChange::Deleted(p)),
                _ => tracked_changes.push(RawShadowChange::Modified(p)),
            }
        }
    }

    // 2. Untracked new files in working tree
    let untracked_out = run_git_bytes(
        shadow_dir,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?;
    let mut untracked: Vec<String> = untracked_out
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| normalize_rel_path(Path::new(String::from_utf8_lossy(s).as_ref())))
        .filter(|p| !p.is_empty() && !is_meta_path(p) && !seen_paths.contains(p))
        .collect();

    // 3. Pair uncommitted `Deleted(old)` + untracked `new` into `Renamed` when content matches
    let mut deleted_indices: Vec<usize> = Vec::new();
    for (i, ch) in tracked_changes.iter().enumerate() {
        if matches!(ch, RawShadowChange::Deleted(_)) {
            deleted_indices.push(i);
        }
    }

    let mut paired_deleted: BTreeSet<usize> = BTreeSet::new();
    let mut paired_untracked: BTreeSet<usize> = BTreeSet::new();
    let mut extra_renames: Vec<RawShadowChange> = Vec::new();

    if !deleted_indices.is_empty() && !untracked.is_empty() {
        for &del_idx in &deleted_indices {
            let old_p = match &tracked_changes[del_idx] {
                RawShadowChange::Deleted(p) => p.clone(),
                _ => continue,
            };
            let old_bytes = match git_show_blob(shadow_dir, baseline_commit, &old_p) {
                Ok(b) => b,
                Err(_) => continue,
            };

            let mut best_match: Option<(usize, f32)> = None;
            for (u_idx, new_p) in untracked.iter().enumerate() {
                if paired_untracked.contains(&u_idx) {
                    continue;
                }
                let new_bytes = match fs::read(safe_join(shadow_dir, Path::new(new_p))?) {
                    Ok(b) => b,
                    Err(_) => continue,
                };
                let ratio = if old_bytes == new_bytes {
                    1.0f32
                } else if !is_likely_binary(&old_bytes) && !is_likely_binary(&new_bytes) {
                    let old_s = String::from_utf8_lossy(&old_bytes);
                    let new_s = String::from_utf8_lossy(&new_bytes);
                    TextDiff::from_lines(old_s.as_ref(), new_s.as_ref()).ratio()
                } else {
                    0.0f32
                };

                if ratio >= 0.55 {
                    let better = match best_match {
                        None => true,
                        Some((_, prev_r)) => ratio > prev_r,
                    };
                    if better {
                        best_match = Some((u_idx, ratio));
                    }
                }
            }

            if let Some((u_idx, _)) = best_match {
                paired_deleted.insert(del_idx);
                paired_untracked.insert(u_idx);
                extra_renames.push(RawShadowChange::Renamed {
                    old_path: old_p,
                    new_path: untracked[u_idx].clone(),
                });
            }
        }
    }

    let mut final_changes: Vec<RawShadowChange> = Vec::new();
    for (i, ch) in tracked_changes.into_iter().enumerate() {
        if !paired_deleted.contains(&i) {
            final_changes.push(ch);
        }
    }
    final_changes.extend(extra_renames);
    for (u_idx, new_p) in untracked.drain(..).enumerate() {
        if !paired_untracked.contains(&u_idx) {
            final_changes.push(RawShadowChange::Added(new_p));
        }
    }

    // Deterministic ordering
    final_changes.sort_by(|a, b| change_sort_key(a).cmp(change_sort_key(b)));
    Ok(final_changes)
}

fn change_sort_key(ch: &RawShadowChange) -> &str {
    match ch {
        RawShadowChange::Modified(p)
        | RawShadowChange::Added(p)
        | RawShadowChange::Deleted(p)
        | RawShadowChange::Renamed { new_path: p, .. } => p.as_str(),
    }
}

/// Split a string into lines while keeping each line's exact trailing `\r\n` or `\n`.
fn split_lines_keep_endings(s: &str) -> Vec<&str> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            lines.push(&s[start..=i]);
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        lines.push(&s[start..]);
    }
    lines
}

fn strip_line_ending(line: &str) -> &str {
    if let Some(s) = line.strip_suffix("\r\n") {
        s
    } else if let Some(s) = line.strip_suffix('\n') {
        s
    } else {
        line
    }
}

fn apply_eol_style(text: &str, target_eol: &str) -> String {
    if target_eol == "\r\n" {
        text.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        text.replace("\r\n", "\n")
    }
}

/// Hunk-level surgical merge preserving untouched original lines (including untouched
/// non-ASCII/Chinese comments, untouched formatting, and CRLF vs LF line endings)
/// 100% byte-for-byte verbatim while reverse-mapping ONLY modified/inserted hunks!
///
/// Returns `Err(reason)` if an unequal-length or unaligned hunk would overwrite original
/// comments with a literal CoSVeil comment placeholder (`// [comment]`, `/* [comment] */`, etc.)
/// whose original comment cannot be unambiguously matched (E4).
#[allow(clippy::too_many_arguments)]
fn surgical_merge_text(
    original_text: &str,
    baseline_shadow_text: &str,
    current_shadow_text: &str,
    orig_rel_path: &Path,
    kind: LanguageKind,
    export_state: &ShadowExportState,
    vault: &Vault,
    config: &Config,
) -> std::result::Result<String, String> {
    let orig_eol = if original_text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let original_count = original_text.lines().count();
    // Primary path: 1-to-1 line alignment between original file and baseline shadow file
    if original_count == baseline_shadow_text.lines().count() {
        return merge_aligned_hunks(
            original_text,
            baseline_shadow_text,
            current_shadow_text,
            orig_eol,
            orig_rel_path,
            kind,
            export_state,
            vault,
            config,
            true,
        );
    }

    // Fallback path when line counts diverged (e.g., multi-line PEM block collapsed to 1 placeholder line):
    // reverse-map baseline & current shadow first; if `rev_base` aligns with `orig_lines`, still merge surgically!
    let rev_base = mapper::reverse_map_content(
        baseline_shadow_text,
        orig_rel_path,
        kind,
        export_state.level,
        vault,
        config,
    );
    let rev_curr = mapper::reverse_map_content(
        current_shadow_text,
        orig_rel_path,
        kind,
        export_state.level,
        vault,
        config,
    );

    if rev_base.lines().count() == original_count {
        return merge_aligned_hunks(
            original_text,
            &rev_base,
            &rev_curr,
            orig_eol,
            orig_rel_path,
            kind,
            export_state,
            vault,
            config,
            false,
        );
    }

    // Last-resort fallback: refuse if it would emit literal redacted comment placeholders
    // that were NOT originally present in the source file!
    let lines = split_lines_keep_endings(&rev_curr);
    let comments = comments_by_line(&rev_curr, &lines, orig_rel_path, kind, config);
    if let Some(ph) = comments.0.values().find_map(|line| first_marker(line)) {
        return Err(format!(
            "cannot safely merge unaligned file '{}': literal comment placeholder '{}' would overwrite original comments",
            orig_rel_path.display(), ph
        ));
    }
    Ok(apply_eol_style(&rev_curr, orig_eol))
}

#[allow(clippy::too_many_arguments)]
fn merge_aligned_hunks(
    original: &str,
    baseline: &str,
    current: &str,
    orig_eol: &str,
    orig_rel_path: &Path,
    kind: LanguageKind,
    export_state: &ShadowExportState,
    vault: &Vault,
    config: &Config,
    need_reverse_map: bool,
) -> std::result::Result<String, String> {
    let orig_lines = split_lines_keep_endings(original);
    let base_lines = split_lines_keep_endings(baseline);
    let curr_lines = split_lines_keep_endings(current);

    // Analyze each complete file once, before diffing. Neither a diff hunk nor
    // a physical line is a safe lexical boundary for a literal or block comment.
    let has_markers = baseline.contains("[comment]") || current.contains("[comment]");
    let index = |text, lines: &[&str]| {
        if has_markers {
            comments_by_line(text, lines, orig_rel_path, kind, config)
        } else {
            CommentIndex::default()
        }
    };
    let orig_comments = index(original, &orig_lines);
    let base_comments = index(baseline, &base_lines);
    let curr_comments = index(current, &curr_lines);
    let render = |chunk: &str| {
        let text = if need_reverse_map {
            mapper::reverse_map_content(
                chunk,
                orig_rel_path,
                kind,
                export_state.level,
                vault,
                config,
            )
        } else {
            chunk.to_owned()
        };
        apply_eol_style(&text, orig_eol)
    };
    let restore_line = |old: usize, new: usize| {
        restore_comment_spans(
            orig_comments.line(old),
            base_comments.line(old),
            curr_comments.line(new),
            curr_lines[new],
            &render,
        )
        .ok_or_else(|| {
            format!(
                "cannot unambiguously restore redacted comment placeholder on line {} of '{}'",
                old + 1,
                orig_rel_path.display()
            )
        })
    };

    let base_norm: Vec<&str> = base_lines.iter().map(|l| strip_line_ending(l)).collect();
    let curr_norm: Vec<&str> = curr_lines.iter().map(|l| strip_line_ending(l)).collect();

    let diff = TextDiff::from_slices(&base_norm, &curr_norm);
    let mut out = String::with_capacity(orig_lines.iter().map(|l| l.len()).sum::<usize>() + 128);

    for op in diff.ops() {
        match *op {
            DiffOp::Equal {
                old_index,
                new_index,
                len,
            } => {
                for k in 0..len {
                    let base = base_comments.line(old_index + k);
                    let curr = curr_comments.line(new_index + k);
                    // A delimiter edited on a preceding line can turn these same
                    // bytes from a real redaction into literal text or vice versa.
                    if !same_marker_layout(base, curr) {
                        return Err(format!(
                            "comment context changed at line {} of '{}'",
                            old_index + k + 1,
                            orig_rel_path.display()
                        ));
                    }
                    let (old, new) = (old_index + k, new_index + k);
                    if base_lines[old].ends_with('\n') != curr_lines[new].ends_with('\n') {
                        // Equal text does not imply an equal EOF terminator. Keep the
                        // original line (including private comments) and its EOL style.
                        out.push_str(strip_line_ending(orig_lines[old]));
                        if curr_lines[new].ends_with('\n') {
                            out.push_str(orig_eol);
                        }
                    } else {
                        out.push_str(orig_lines[old]);
                    }
                }
            }
            DiffOp::Delete { .. } => {
                // Omitted in restored output
            }
            DiffOp::Insert {
                new_index, new_len, ..
            } => {
                if (new_index..new_index + new_len)
                    .any(|i| first_marker(curr_comments.line(i)).is_some())
                {
                    return Err(format!(
                        "cannot bind inserted redacted comment to an original line in '{}'",
                        orig_rel_path.display()
                    ));
                }
                // Ensure preceding line ended with newline before appending inserted lines
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push_str(orig_eol);
                }
                let raw_chunk: String = curr_lines[new_index..new_index + new_len].concat();
                out.push_str(&render(&raw_chunk));
            }
            DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => {
                // E4: Generalize inline/standalone comment placeholder restoration to ALL
                // equal-length replacement hunks (`old_len == new_len`), line by line!
                if old_len == new_len {
                    for k in 0..old_len {
                        out.push_str(&restore_line(old_index + k, new_index + k)?);
                    }
                    continue;
                }

                // Unequal-length replacement hunk (`old_len != new_len`):
                // Check whether any new line carries a CoSVeil comment placeholder (`// [comment]`,
                // `/* [comment] */`, `# [comment]`, `-- [comment]`, `<!-- [comment] -->`).
                let base_phs: Vec<_> = (old_index..old_index + old_len)
                    .filter_map(|i| first_marker(base_comments.line(i)).map(|ph| (i, ph)))
                    .collect();
                let curr_phs: Vec<_> = (new_index..new_index + new_len)
                    .filter_map(|i| first_marker(curr_comments.line(i)).map(|ph| (i, ph)))
                    .collect();

                if curr_phs.is_empty() && base_phs.is_empty() {
                    let raw_chunk: String = curr_lines[new_index..new_index + new_len].concat();
                    out.push_str(&render(&raw_chunk));
                } else if base_phs.len() == 1
                    && curr_phs.len() == 1
                    && base_phs[0].1 == curr_phs[0].1
                {
                    // Single unambiguous comment placeholder in both old and new hunks:
                    // restore that unique original comment cleanly line-by-line!
                    for i in new_index..new_index + new_len {
                        if i == curr_phs[0].0 {
                            out.push_str(&restore_line(base_phs[0].0, i)?);
                        } else {
                            out.push_str(&render(curr_lines[i]));
                        }
                    }
                } else {
                    // E4: Multiple or unmatched redacted comment placeholders in an unequal-length
                    // hunk cannot be mapped unambiguously — fail with Conflict rather than
                    // silently writing literal `// [comment]` over original comments!
                    return Err(format!(
                        "ambiguous redacted comment placeholder in unequal-length hunk (lines {}..{} of '{}'): aborting to avoid overwriting original comments",
                        old_index + 1,
                        old_index + old_len,
                        orig_rel_path.display()
                    ));
                }
            }
        }
    }

    Ok(out)
}

#[derive(Clone, Copy)]
struct LineComment<'a> {
    start: usize,
    raw: &'a str,
    family: &'static str,
    first: bool,
    last: bool,
    marker: Option<&'static str>,
}

#[derive(Default)]
struct CommentIndex<'a>(BTreeMap<usize, Vec<LineComment<'a>>>);

impl<'a> CommentIndex<'a> {
    fn line(&self, row: usize) -> &[LineComment<'a>] {
        self.0.get(&row).map(Vec::as_slice).unwrap_or_default()
    }
}

/// Intersect the export grammar's comment spans with physical lines. A multiline
/// redaction has an opening marker and independent body/closing fragments, so
/// editing code after its closing delimiter must also recover that original tail.
fn comments_by_line<'a>(
    source: &'a str,
    lines: &[&str],
    path: &Path,
    kind: LanguageKind,
    config: &Config,
) -> CommentIndex<'a> {
    let mut out = CommentIndex::default();
    let mut offset = 0;
    let starts: Vec<_> = lines
        .iter()
        .map(|line| {
            let start = offset;
            offset += line.len();
            start
        })
        .collect();
    for comment in mapper::restorable_comments(source, path, kind, config) {
        let span = comment.span;
        if span.start >= span.end {
            continue;
        }
        let whole = &source[span.start..span.end];
        let (family, single, opening, middle, closing) =
            if kind == LanguageKind::Python && comment.is_doc {
                (
                    "docstring",
                    "\"\"\"[comment]\"\"\"",
                    "\"\"\"[comment]",
                    "",
                    "\"\"\"",
                )
            } else if whole.starts_with("/*") {
                ("/*", "/* [comment] */", "/* [comment]", " *", " */")
            } else if whole.starts_with("<!--") {
                ("<!--", "<!-- [comment] -->", "<!-- [comment]", "", "-->")
            } else if whole.starts_with("//") {
                ("//", "// [comment]", "", "", "")
            } else if whole.starts_with("--") {
                ("--", "-- [comment]", "", "", "")
            } else {
                // Properties also accepts '!' as the original comment introducer.
                ("#", "# [comment]", "", "", "")
            };
        let first_row = starts.partition_point(|&start| start <= span.start) - 1;
        let is_redacted_block = !opening.is_empty() && whole.lines().next() == Some(opening);
        for row in first_row..lines.len() {
            let offset = starts[row];
            if offset >= span.end {
                break;
            }
            let start = span.start.max(offset);
            let end = span.end.min(offset + strip_line_ending(lines[row]).len());
            let raw = &source[start..end];
            let first = row == first_row;
            let last = span.end <= offset + lines[row].len();
            let marker = if first && last {
                if raw == single || (!comment.is_block && raw.starts_with(single)) {
                    Some(single)
                } else {
                    None
                }
            } else if is_redacted_block {
                let expected = if first {
                    opening
                } else if last {
                    closing
                } else {
                    middle
                };
                if raw == expected {
                    Some(expected)
                } else {
                    None
                }
            } else {
                None
            };
            out.0.entry(row).or_default().push(LineComment {
                start: start - offset,
                raw,
                family,
                first,
                last,
                marker,
            });
        }
    }
    out
}

fn first_marker(line: &[LineComment]) -> Option<&'static str> {
    line.iter().find_map(|c| c.marker)
}

fn same_marker_layout(base: &[LineComment], curr: &[LineComment]) -> bool {
    let markers = |c: &LineComment| c.marker.map(|ph| (c.start, ph, c.first, c.last));
    base.iter()
        .filter_map(markers)
        .eq(curr.iter().filter_map(markers))
}

/// Restore original spans directly; reverse-map only the shadow text between
/// markers. This needs no second lexer pass on a contextless reverse-mapped line.
fn restore_comment_spans(
    orig: &[LineComment],
    base: &[LineComment],
    curr: &[LineComment],
    curr_line: &str,
    render: &impl Fn(&str) -> String,
) -> Option<String> {
    if first_marker(base).is_none() && first_marker(curr).is_none() {
        return Some(render(curr_line));
    }
    if orig.len() != base.len() || curr.len() != base.len() {
        return None;
    }
    let mut out = String::new();
    let mut pos = 0;
    for ((old, baseline), edited) in orig.iter().zip(base).zip(curr) {
        let shape = |c: &LineComment| (c.family, c.first, c.last);
        if shape(old) != shape(baseline)
            || shape(edited) != shape(baseline)
            || edited.marker != baseline.marker
        {
            return None;
        }
        if let Some(ph) = edited.marker {
            out.push_str(&render(curr_line.get(pos..edited.start)?));
            out.push_str(old.raw);
            pos = edited.start + ph.len();
        }
    }
    out.push_str(&render(&curr_line[pos..]));
    Some(out)
}

#[cfg(test)]
fn find_inline_line_comment(line: &str) -> Option<usize> {
    let lines = split_lines_keep_endings(line);
    comments_by_line(
        line,
        &lines,
        Path::new("T.java"),
        LanguageKind::Java,
        &Config::default(),
    )
    .line(0)
    .iter()
    .find(|c| c.family == "//")
    .map(|c| c.start)
}

fn make_unified_diff(old_label: &str, new_label: &str, old_text: &str, new_text: &str) -> String {
    let a = if old_label == "/dev/null" {
        "/dev/null".to_string()
    } else {
        format!("a/{}", old_label)
    };
    let b = if new_label == "/dev/null" {
        "/dev/null".to_string()
    } else {
        format!("b/{}", new_label)
    };
    TextDiff::from_lines(old_text, new_text)
        .unified_diff()
        .context_radius(3)
        .header(&a, &b)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ShadowExportState, ShadowFileRecord};
    use crate::types::{AnonymizationLevel, EffectiveCommentPolicy, FileAnalysis};
    use std::process::Command;
    use tempfile::TempDir;

    #[test]
    fn case_insensitive_plan_rejects_alias_adds_and_case_only_renames() {
        let op = |shadow: &str, dest: &str, kind| RestoreFileOp {
            kind,
            shadow_rel_path: shadow.into(),
            original_rel_path: dest.into(),
            unified_diff: String::new(),
            new_content: None,
            is_binary: false,
        };
        let ops = vec![
            op("one.txt", "Payroll.txt", FileChangeKind::Added),
            op("two.txt", "payroll.txt", FileChangeKind::Added),
            op(
                "new.txt",
                "note.TXT",
                FileChangeKind::Renamed {
                    from_shadow: "old.txt".into(),
                    from_original: "Note.txt".into(),
                },
            ),
        ];
        let mut conflicts = Vec::new();
        detect_planned_operation_collisions(&ops, &mut conflicts, |p| Ok(case_key(p, false)))
            .unwrap();
        assert_eq!(conflicts.len(), 2);
        for pair in [["one.txt", "two.txt"], ["old.txt", "new.txt"]] {
            assert!(conflicts
                .iter()
                .any(|c| pair.iter().all(|n| c.shadow_rel_path.contains(n))));
        }
        conflicts.clear();
        detect_planned_operation_collisions(&ops, &mut conflicts, |p| Ok(case_key(p, true)))
            .unwrap();
        assert!(conflicts.is_empty());
    }

    fn git_cmd(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git command failed");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn setup_exported_pair() -> (TempDir, TempDir, Config, Vault) {
        let orig_dir = TempDir::new().unwrap();
        let shadow_dir = TempDir::new().unwrap();

        let mut cfg = Config::default();
        cfg.stem_glossary
            .insert("acme".to_string(), "nalvor".to_string());
        cfg.stem_glossary
            .insert("payroll".to_string(), "velrik".to_string());
        cfg.stem_glossary
            .insert("subsidiary".to_string(), "torvek".to_string());

        let svc_rel = "src/main/java/com/acme/payroll/service/PayrollService.java";
        let svc_orig = "package com.acme.payroll.service;\r\n\
// 薪酬核算服务：保留原始中文注释\r\n\
public class PayrollService {\r\n\
    private static final String KEY = \"sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c\";\r\n\
    public int computePayrollNet(int gross, int tax) {\r\n\
        return gross - tax;\r\n\
    }\r\n\
    // 不可修改的旧财务说明（包含子公司逻辑）\r\n\
    public String untouchedMethod() {\r\n\
        return \"ok\";\r\n\
    }\r\n\
}\r\n";

        let untouched_rel = "src/main/java/com/acme/payroll/util/HelperNotes.java";
        let untouched_orig =
            "package com.acme.payroll.util;\n// 未修改文件中文注释\npublic class HelperNotes {}\n";

        let svc_abs = orig_dir.path().join(svc_rel);
        fs::create_dir_all(svc_abs.parent().unwrap()).unwrap();
        fs::write(&svc_abs, svc_orig).unwrap();

        let unt_abs = orig_dir.path().join(untouched_rel);
        fs::create_dir_all(unt_abs.parent().unwrap()).unwrap();
        fs::write(&unt_abs, untouched_orig).unwrap();

        let mut vault = Vault::new_deterministic("restore-unit-seed");
        let files = vec![
            (PathBuf::from(svc_rel), svc_orig.to_string()),
            (PathBuf::from(untouched_rel), untouched_orig.to_string()),
        ];
        mapper::discover_repo_vocabulary(&files, &cfg, &mut vault).unwrap();

        let policy = cfg.comment_policy.resolve(AnonymizationLevel::L2);
        let mut records = Vec::new();
        for (rel, content) in &files {
            let rel_str = normalize_rel_path(rel);
            let kind = LanguageKind::from_path(rel);
            let shadow_rel = mapper::map_file_path(
                &rel_str,
                kind,
                &FileAnalysis::default(),
                AnonymizationLevel::L2,
                &mut vault,
                &cfg,
            )
            .unwrap();
            let shadow_content = mapper::anonymize_content(
                content,
                rel,
                kind,
                AnonymizationLevel::L2,
                policy,
                &mut vault,
                &cfg,
            )
            .unwrap();

            let shadow_abs = shadow_dir.path().join(&shadow_rel);
            fs::create_dir_all(shadow_abs.parent().unwrap()).unwrap();
            fs::write(&shadow_abs, &shadow_content).unwrap();

            records.push(ShadowFileRecord {
                original_path: rel_str,
                shadow_path: shadow_rel,
                original_sha256: sha256_hex(content.as_bytes()),
                shadow_sha256: sha256_hex(shadow_content.as_bytes()),
                is_binary: false,
                is_skeleton: false,
                shadow_readonly: None,
                shadow_unix_mode: None,
            });
        }

        // Init clean baseline git repo in shadow_dir
        git_cmd(shadow_dir.path(), &["init"]);
        git_cmd(
            shadow_dir.path(),
            &["config", "user.name", "CoSVeil Baseline"],
        );
        git_cmd(
            shadow_dir.path(),
            &["config", "user.email", "baseline@example.invalid"],
        );
        git_cmd(shadow_dir.path(), &["add", "-A"]);
        git_cmd(shadow_dir.path(), &["commit", "-m", "cosveil baseline"]);
        let baseline_sha = git_cmd(shadow_dir.path(), &["rev-parse", "HEAD"]);

        let mut state = ShadowExportState::new(
            shadow_dir.path(),
            AnonymizationLevel::L2,
            EffectiveCommentPolicy::RedactNonAscii,
            baseline_sha,
            None,
            1700000000,
        );
        for rec in records {
            state.record_file(rec);
        }
        let mut store = ShadowStateStore::default();
        store.upsert_export(state);

        cfg.save(orig_dir.path()).unwrap();
        vault.save(orig_dir.path()).unwrap();
        store.save(orig_dir.path()).unwrap();

        (orig_dir, shadow_dir, cfg, vault)
    }

    #[test]
    fn surgical_restore_preserves_chinese_comments_crlf_and_creates_ai_files() {
        let (orig_dir, shadow_dir, _cfg, _vault) = setup_exported_pair();

        // Simulate AI editing PayrollService (mapped to VelrikService) with a bug fix + brand-new method
        let shadow_svc = shadow_dir
            .path()
            .join("src/main/java/com/nalvor/velrik/service/VelrikService.java");
        let cur = fs::read_to_string(&shadow_svc).unwrap();
        let edited = cur.replace(
            "return gross - tax;",
            "if (tax < 0) { throw new IllegalArgumentException(); }\r\n        return validateVelrikBatch(gross - tax);",
        );
        fs::write(&shadow_svc, edited).unwrap();

        // Simulate AI creating a brand-new untracked file using mapped fake stems!
        let ai_new_shadow = shadow_dir
            .path()
            .join("src/main/java/com/nalvor/velrik/util/VelrikAuditHelper.java");
        fs::create_dir_all(ai_new_shadow.parent().unwrap()).unwrap();
        fs::write(
            &ai_new_shadow,
            "package com.nalvor.velrik.util;\npublic class VelrikAuditHelper {\n    public static final int MAX_VELRIK_RETRY = 3;\n}\n",
        )
        .unwrap();

        // 1. Dry-run MUST NOT touch original repo
        let orig_svc_path = orig_dir
            .path()
            .join("src/main/java/com/acme/payroll/service/PayrollService.java");
        let before_bytes = fs::read(&orig_svc_path).unwrap();

        let dry = run_restore(&RestoreOptions {
            repo_root: orig_dir.path().to_path_buf(),
            shadow_dir: shadow_dir.path().to_path_buf(),
            apply: false,
        })
        .unwrap();
        assert!(!dry.applied);
        assert!(dry.conflicts.is_empty());
        assert_eq!(dry.operations.len(), 2);
        assert_eq!(fs::read(&orig_svc_path).unwrap(), before_bytes);
        assert!(!orig_dir
            .path()
            .join("src/main/java/com/acme/payroll/util/PayrollAuditHelper.java")
            .exists());

        // 2. Apply restore!
        let applied = run_restore(&RestoreOptions {
            repo_root: orig_dir.path().to_path_buf(),
            shadow_dir: shadow_dir.path().to_path_buf(),
            apply: true,
        })
        .unwrap();
        assert!(applied.applied);

        let restored_svc = fs::read_to_string(&orig_svc_path).unwrap();
        // Original Chinese comments & L1 secret & CRLF preserved 100% verbatim!
        assert!(restored_svc.contains("// 薪酬核算服务：保留原始中文注释\r\n"));
        assert!(restored_svc.contains("// 不可修改的旧财务说明（包含子公司逻辑）\r\n"));
        assert!(restored_svc.contains("sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"));
        // AI bug fix & brand-new invented identifier restored cleanly!
        assert!(restored_svc.contains("return validatePayrollBatch(gross - tax);\r\n"));

        // Newly AI-created file landed at exact reverse-mapped path & content!
        let restored_new_path = orig_dir
            .path()
            .join("src/main/java/com/acme/payroll/util/PayrollAuditHelper.java");
        assert!(restored_new_path.is_file());
        let restored_new = fs::read_to_string(&restored_new_path).unwrap();
        assert!(restored_new.contains("package com.acme.payroll.util;"));
        assert!(restored_new.contains("public class PayrollAuditHelper"));
        assert!(restored_new.contains("MAX_PAYROLL_RETRY"));
    }

    #[test]
    fn conflict_detection_aborts_atomically_without_touching_files() {
        let (orig_dir, shadow_dir, _cfg, _vault) = setup_exported_pair();

        // Local user modifies original PayrollService.java after export
        let orig_svc_path = orig_dir
            .path()
            .join("src/main/java/com/acme/payroll/service/PayrollService.java");
        let local_edit = format!(
            "{}\n// local user edit\n",
            fs::read_to_string(&orig_svc_path).unwrap()
        );
        fs::write(&orig_svc_path, &local_edit).unwrap();

        // AI edits shadow PayrollService + creates a new file
        let shadow_svc = shadow_dir
            .path()
            .join("src/main/java/com/nalvor/velrik/service/VelrikService.java");
        let cur = fs::read_to_string(&shadow_svc).unwrap();
        fs::write(&shadow_svc, cur.replace("gross - tax", "gross")).unwrap();

        let ai_new_shadow = shadow_dir
            .path()
            .join("src/main/java/com/nalvor/velrik/util/VelrikExtra.java");
        fs::write(
            &ai_new_shadow,
            "package com.nalvor.velrik.util;\npublic class VelrikExtra {}\n",
        )
        .unwrap();

        // Apply MUST fail with Conflict and leave BOTH files untouched!
        let err = run_restore(&RestoreOptions {
            repo_root: orig_dir.path().to_path_buf(),
            shadow_dir: shadow_dir.path().to_path_buf(),
            apply: true,
        })
        .unwrap_err();

        match err {
            CosveilError::Conflict(items) => {
                assert_eq!(items.len(), 1);
                assert!(items[0].original_rel_path.ends_with("PayrollService.java"));
            }
            other => panic!("expected Conflict error, got {:?}", other),
        }

        // Original file still has user's local edit AND new file was NOT half-applied!
        assert_eq!(fs::read_to_string(&orig_svc_path).unwrap(), local_edit);
        assert!(!orig_dir
            .path()
            .join("src/main/java/com/acme/payroll/util/PayrollExtra.java")
            .exists());
    }

    #[test]
    fn restore_handles_committed_rename_and_delete() {
        let (orig_dir, shadow_dir, _cfg, _vault) = setup_exported_pair();

        // Rename HelperNotes.java -> VelrikNotes.java and commit in shadow
        let old_shadow = shadow_dir
            .path()
            .join("src/main/java/com/nalvor/velrik/util/HelperNotes.java");
        let new_shadow = shadow_dir
            .path()
            .join("src/main/java/com/nalvor/velrik/util/VelrikNotes.java");
        fs::rename(&old_shadow, &new_shadow).unwrap();
        git_cmd(shadow_dir.path(), &["add", "-A"]);
        git_cmd(shadow_dir.path(), &["commit", "-m", "rename helper"]);

        let plan = run_restore(&RestoreOptions {
            repo_root: orig_dir.path().to_path_buf(),
            shadow_dir: shadow_dir.path().to_path_buf(),
            apply: true,
        })
        .unwrap();
        assert!(plan.applied);
        assert_eq!(plan.operations.len(), 1);
        assert!(matches!(
            plan.operations[0].kind,
            FileChangeKind::Renamed { .. }
        ));

        assert!(!orig_dir
            .path()
            .join("src/main/java/com/acme/payroll/util/HelperNotes.java")
            .exists());
        let renamed_orig = orig_dir
            .path()
            .join("src/main/java/com/acme/payroll/util/PayrollNotes.java");
        assert!(renamed_orig.is_file());
        // Original untouched Chinese comment inside renamed file is STILL preserved!
        assert!(fs::read_to_string(&renamed_orig)
            .unwrap()
            .contains("// 未修改文件中文注释"));
    }

    #[test]
    fn safe_target_guard_and_inline_comment_url_safety() {
        assert!(validate_safe_restore_target("src/main/App.java").is_ok());
        assert!(validate_safe_restore_target("").is_err());
        assert!(validate_safe_restore_target("../escape.txt").is_err());
        assert!(validate_safe_restore_target("sub/../escape.txt").is_err());
        assert!(validate_safe_restore_target("/etc/passwd").is_err());
        assert!(validate_safe_restore_target(".cosveil/vault.json").is_err());
        assert!(validate_safe_restore_target("sub/.cosveil/evil.json").is_err());
        assert!(validate_safe_restore_target("sub/.git/hooks/pre-commit").is_err());

        let line = r#"return "https://erp-api.acme-corp.internal/v2/payroll"; // 财务接口中文说明"#;
        let idx = find_inline_line_comment(line).unwrap();
        assert_eq!(&line[idx..], "// 财务接口中文说明");
        assert_eq!(find_inline_line_comment(r#"return "https://a.b/c";"#), None);
    }

    #[test]
    fn e3_duplicate_added_destinations_rejected_even_with_force() {
        let (orig_dir, shadow_dir, _cfg, _vault) = setup_exported_pair();

        // Add TWO new files in shadow that BOTH reverse-map to `PayrollNote.txt`!
        fs::write(shadow_dir.path().join("PayrollNote.txt"), "A\n").unwrap();
        fs::write(shadow_dir.path().join("VelrikNote.txt"), "B\n").unwrap();

        let opts = RestoreOptions {
            repo_root: orig_dir.path().to_path_buf(),
            shadow_dir: shadow_dir.path().to_path_buf(),
            apply: true,
        };

        // Must fail EVEN when `force == true` and write ZERO files!
        let err = run_restore_with_force(&opts, true).unwrap_err();
        match err {
            CosveilError::Conflict(items) => {
                assert!(!items.is_empty());
                let msg = format!("{:?}", items);
                assert!(msg.contains("PayrollNote.txt"), "{}", msg);
                assert!(msg.contains("VelrikNote.txt"), "{}", msg);
            }
            other => panic!("expected Conflict error, got {:?}", other),
        }
        assert!(!orig_dir.path().join("PayrollNote.txt").exists());
    }

    #[test]
    fn e4_multiline_replacement_preserves_comments_and_aborts_on_ambiguous_placeholder() {
        let (orig_dir, shadow_dir, cfg, vault) = setup_exported_pair();

        let export_state = ShadowExportState::new(
            shadow_dir.path(),
            AnonymizationLevel::L2,
            EffectiveCommentPolicy::RedactNonAscii,
            "deadbeef".to_string(),
            None,
            1700000000,
        );

        // Two adjacent modified lines with inline Chinese comments -> MUST preserve BOTH comments!
        let orig = "class T {\n    int a = 1; // 甲\n    int b = 2; // 乙\n}\n";
        let base = "class T {\n    int a = 1; // [comment]\n    int b = 2; // [comment]\n}\n";
        let curr = "class T {\n    int a = 3; // [comment]\n    int b = 4; // [comment]\n}\n";

        let merged = surgical_merge_text(
            orig,
            base,
            curr,
            Path::new("T.java"),
            LanguageKind::Java,
            &export_state,
            &vault,
            &cfg,
        )
        .unwrap();
        assert_eq!(
            merged,
            "class T {\n    int a = 3; // 甲\n    int b = 4; // 乙\n}\n"
        );

        // Unequal-length hunk leaving 1 ambiguous `// [comment]` over 2 original comments -> MUST error!
        let ambiguous = "class T {\n    int c = 9; // [comment]\n}\n";
        let err = surgical_merge_text(
            orig,
            base,
            ambiguous,
            Path::new("T.java"),
            LanguageKind::Java,
            &export_state,
            &vault,
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("ambiguous"), "unexpected error: {}", err);
        let _ = orig_dir;
    }

    #[test]
    fn e10_l1_restore_keeps_new_file_name_unchanged_despite_l2_vault_stems() {
        let (orig_dir, _l2_shadow, _cfg, _vault) = setup_exported_pair();

        // Export a second shadow at L1 using the SAME initialized repo & vault (which has payroll->velrik)
        let l1_shadow = TempDir::new().unwrap();
        fs::write(l1_shadow.path().join("README.txt"), "hello\n").unwrap();
        git_cmd(l1_shadow.path(), &["init"]);
        git_cmd(
            l1_shadow.path(),
            &["config", "user.name", "CoSVeil Baseline"],
        );
        git_cmd(
            l1_shadow.path(),
            &["config", "user.email", "baseline@example.invalid"],
        );
        git_cmd(l1_shadow.path(), &["add", "-A"]);
        git_cmd(l1_shadow.path(), &["commit", "-m", "cosveil baseline"]);
        let base_sha = git_cmd(l1_shadow.path(), &["rev-parse", "HEAD"]);

        let mut store = ShadowStateStore::load(orig_dir.path()).unwrap();
        store.upsert_export(ShadowExportState::new(
            l1_shadow.path(),
            AnonymizationLevel::L1,
            EffectiveCommentPolicy::Keep,
            base_sha,
            None,
            1700000001,
        ));
        store.save(orig_dir.path()).unwrap();

        // Add `VelrikNote.txt` inside the L1 shadow — restore MUST create `VelrikNote.txt`, NOT `PayrollNote.txt`!
        fs::write(l1_shadow.path().join("VelrikNote.txt"), "velrik note\n").unwrap();

        let plan = run_restore(&RestoreOptions {
            repo_root: orig_dir.path().to_path_buf(),
            shadow_dir: l1_shadow.path().to_path_buf(),
            apply: true,
        })
        .unwrap();
        assert!(plan.applied);
        assert!(orig_dir.path().join("VelrikNote.txt").is_file());
        assert!(!orig_dir.path().join("PayrollNote.txt").exists());
        assert_eq!(
            fs::read_to_string(orig_dir.path().join("VelrikNote.txt")).unwrap(),
            "velrik note\n"
        );
    }
}
