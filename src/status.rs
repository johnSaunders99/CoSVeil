//! Read-only inspection: no status refresh, filters, external diffs, hooks or writes to the index.
use crate::config::{Config, ShadowStateStore};
use crate::init::{
    is_symlink_or_reparse, validate_shadow_git, verify_cosveil_dir_not_symlinked, IsolatedGitEnv,
};
use crate::restore::{safe_join, validate_safe_restore_target};
use crate::types::{sha256_hex, AnonymizationLevel, CommentPolicy, CosveilError, Result};
use crate::Vault;
use serde::Serialize;
use std::{collections::BTreeMap, fs, path::Path};

#[derive(Default, Serialize)]
struct Changes {
    modified: usize,
    added: usize,
    deleted: usize,
    untracked: usize,
    extra_commits: usize,
    baseline_reachable: bool,
}
#[derive(Serialize)]
struct Shadow {
    shadow_path: String,
    level: AnonymizationLevel,
    sliced: bool,
    exported_files: usize,
    skeleton_files: usize,
    exists: bool,
    pending: Option<Changes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inspection_error: Option<String>,
    original_drift: usize,
}
#[derive(Serialize)]
struct Dashboard {
    level: AnonymizationLevel,
    comment_policy: CommentPolicy,
    mapped_stems: usize,
    protected_words: usize,
    auto_protected_dependencies: usize,
    l1_tokens: usize,
    shadows: Vec<Shadow>,
}

fn pending(iso: &IsolatedGitEnv, path: &Path, base: &str) -> Result<Changes> {
    validate_shadow_git(path, iso)?;
    if !(base.len() == 40 || base.len() == 64) || !base.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CosveilError::Git("invalid recorded commit id".into()));
    }
    let run = |args: &[&str]| -> Result<Vec<u8>> {
        let o = iso
            .command(path)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .args(args)
            .output()
            .map_err(|e| CosveilError::io(path, e))?;
        if !o.status.success() {
            return Err(CosveilError::Git(format!(
                "cannot inspect {} in {}",
                args[0],
                path.display()
            )));
        }
        Ok(o.stdout)
    };
    let diff = run(&[
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--ignore-submodules=all",
        "--name-status",
        "-z",
        base,
        "--",
    ])?;
    let mut changes = Changes::default();
    let mut parts = diff.split(|&b| b == 0);
    while let Some(s) = parts.next() {
        if s.is_empty() {
            break;
        }
        parts
            .next()
            .ok_or_else(|| CosveilError::Git("incomplete diff record".into()))?;
        match s {
            b"A" => changes.added += 1,
            b"D" => changes.deleted += 1,
            _ => changes.modified += 1,
        }
    }
    changes.untracked = run(&["ls-files", "--others", "--exclude-standard", "-z"])?
        .iter()
        .filter(|&&b| b == 0)
        .count();
    let count = |range: &str| -> Result<usize> {
        let bytes = run(&["rev-list", "--count", range, "--"])?;
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| CosveilError::Git("invalid commit count".into()))
    };
    changes.extra_commits = count(&format!("{}..HEAD", base))?;
    changes.baseline_reachable = count(&format!("HEAD..{}", base))? == 0;
    Ok(changes)
}

pub(crate) fn show(repo: &Path, json: bool) -> Result<()> {
    verify_cosveil_dir_not_symlinked(repo)?;
    let cfg = Config::load(repo)?;
    let vault = Vault::load(repo)?;
    let store = ShadowStateStore::load(repo)?;
    let mut dashboard = Dashboard {
        level: cfg.default_level,
        comment_policy: cfg.comment_policy,
        mapped_stems: vault.stems.len(),
        protected_words: cfg.protected_words.len(),
        auto_protected_dependencies: vault.dependency_words.len(),
        l1_tokens: vault.l1_tokens.len(),
        shadows: Vec::new(),
    };
    let iso = IsolatedGitEnv::new()?;
    let mut hashes = BTreeMap::new();
    let mut incomplete = false;
    for state in store.exports.values() {
        let path = Path::new(&state.shadow_dir);
        if !path.is_absolute() || is_symlink_or_reparse(path)? {
            return Err(CosveilError::Config("unsafe recorded shadow path".into()));
        }
        let exists = path.is_dir();
        let (pending, inspection_error) = if exists {
            match pending(&iso, path, &state.baseline_commit) {
                Ok(p) => (Some(p), None),
                Err(e) => {
                    incomplete = true;
                    (None, Some(e.to_string()))
                }
            }
        } else {
            (None, None)
        };
        let mut drift = 0;
        for rec in state.files_by_original.values() {
            if !hashes.contains_key(&rec.original_path) {
                let src = safe_join(repo, &validate_safe_restore_target(&rec.original_path)?)?;
                let hash = match fs::metadata(&src) {
                    Ok(m) if m.is_file() => Some(sha256_hex(
                        &fs::read(&src).map_err(|e| CosveilError::io(&src, e))?,
                    )),
                    Ok(_) => None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(CosveilError::io(&src, e)),
                };
                hashes.insert(rec.original_path.clone(), hash);
            }
            if hashes[&rec.original_path].as_deref() != Some(&rec.original_sha256) {
                drift += 1;
            }
        }
        dashboard.shadows.push(Shadow {
            shadow_path: state.shadow_dir.clone(),
            level: state.level,
            sliced: state.sliced,
            exported_files: state.files_by_original.len(),
            skeleton_files: state
                .files_by_original
                .values()
                .filter(|r| r.is_skeleton)
                .count(),
            exists,
            pending,
            inspection_error,
            original_drift: drift,
        });
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&dashboard)
                .map_err(|e| CosveilError::Other(e.to_string()))?
        );
    } else {
        println!("Level {} | comments {:?} | {} mapped stems | {} configured + {} manifest-protected words | {} L1 tokens",dashboard.level,dashboard.comment_policy,dashboard.mapped_stems,dashboard.protected_words,dashboard.auto_protected_dependencies,dashboard.l1_tokens);
        if dashboard.shadows.is_empty() {
            println!("No recorded shadow exports.");
        }
        for s in dashboard.shadows {
            println!(
                "{} [{}] {}",
                s.shadow_path,
                s.level,
                if s.exists { "present" } else { "missing" }
            );
            if s.sliced {
                println!(
                    "  Slice: {} files ({} full, {} read-only skeletons)",
                    s.exported_files,
                    s.exported_files - s.skeleton_files,
                    s.skeleton_files
                );
            }
            if let Some(error) = s.inspection_error {
                println!("  Inspection unavailable: {}", error);
            }
            if let Some(p) = s.pending {
                println!(
                    "  modified {}, added {}, deleted {}, untracked {}, extra commits {}",
                    p.modified, p.added, p.deleted, p.untracked, p.extra_commits
                );
                if !p.baseline_reachable {
                    println!("  Warning: HEAD no longer descends from the export baseline.");
                }
            }
            if s.original_drift > 0 {
                println!(
                    "  Restore warning: {} original file(s) changed or missing since export.",
                    s.original_drift
                );
            }
        }
    }
    if incomplete {
        return Err(CosveilError::Git(
            "one or more recorded shadows could not be inspected".into(),
        ));
    }
    Ok(())
}
