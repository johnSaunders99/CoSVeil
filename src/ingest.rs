//! Import a web chat's text patch into a private, in-memory shadow overlay. Only
//! paths named in that patch are eligible for restore, never unrelated shadow edits.
pub(crate) mod patch;
mod transaction;
use crate::config::ShadowExportState;
use crate::restore::{self, RestoreOptions};
use crate::types::{CosveilError, RestoreFileOp, Result};
use patch::{bad, Section};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub(crate) fn run(opts: RestoreOptions, input: PathBuf, force: bool, json: bool) -> Result<()> {
    crate::output::reject_links(&opts.repo_root)?;
    crate::output::reject_links(&opts.shadow_dir)?;
    let mut reader: Box<dyn Read> = if input == Path::new("-") {
        Box::new(std::io::stdin())
    } else {
        crate::output::check_prompt_input(&input, &opts.repo_root)?;
        regular(&input)?.ok_or_else(|| bad("patch input is not a regular file"))?;
        Box::new(fs::File::open(&input).map_err(|e| CosveilError::io(&input, e))?)
    };
    // Do not allocate based on an untrusted header/count. This also bounds piped input.
    const LIMIT: u64 = 16 * 1024 * 1024;
    let mut text = String::new();
    reader.by_ref().take(LIMIT + 1).read_to_string(&mut text)?;
    if text.len() as u64 > LIMIT {
        return Err(bad("patch exceeds 16 MiB"));
    }
    let sections = patch::parse(&text)?;
    let plan = restore::restore_with_patch(&opts, force, Some(&sections))?;
    if json {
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
        println!(
            "{}",
            serde_json::json!({"applied": plan.applied, "patch_files": sections.len(),
            "baseline_commit": plan.baseline_commit, "operations": operations, "conflicts": plan.conflicts})
        );
    } else {
        println!(
            "{} {} patch file(s).",
            if plan.applied {
                "Applied"
            } else {
                "Previewing"
            },
            sections.len()
        );
        print!("{}", restore::format_restore_plan(&plan));
    }
    Ok(())
}

/// Single-link regular files only. Never read a pipe, device or metadata alias as a patch.
pub(crate) fn regular(path: &Path) -> Result<Option<fs::Metadata>> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CosveilError::io(path, e)),
    };
    if !m.is_file() || crate::init::metadata_is_symlink_or_reparse(&m) {
        return Err(bad("linked or non-regular file"));
    }
    #[cfg(unix)]
    let links = std::os::unix::fs::MetadataExt::nlink(&m);
    #[cfg(windows)]
    let links = crate::win_file_info::link_count(path).map_err(|e| CosveilError::io(path, e))?;
    if links != 1 {
        return Err(bad("hard-linked files are not patch targets or inputs"));
    }
    Ok(Some(m))
}

pub(crate) struct Image {
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}
pub(crate) type Staged = BTreeMap<String, Image>;
pub(crate) fn target(root: &Path, name: &str) -> Result<PathBuf> {
    if !patch::portable(name) {
        return Err(bad("unsafe or ambiguous path"));
    }
    restore::safe_join(root, &restore::validate_safe_restore_target(name)?)
}

pub(crate) fn stage(
    shadow: &Path,
    state: &ShadowExportState,
    sections: &[Section],
) -> Result<Staged> {
    let mut staged = Staged::new();
    let mut reserved = BTreeSet::new();
    for r in state.files_by_original.values().filter(|r| r.is_skeleton) {
        reserved.insert(r.shadow_path.to_uppercase().to_lowercase());
    }
    for s in sections {
        let key = s.path.to_uppercase().to_lowercase();
        // Reject the intent to touch a skeleton, even for a no-op hunk or a case alias.
        if Path::new(&key)
            .ancestors()
            .any(|p| reserved.contains(&p.to_string_lossy().replace('\\', "/")))
            || reserved
                .range(format!("{}/", key)..)
                .next()
                .map_or(false, |p| p.starts_with(&format!("{}/", key)))
        {
            return Err(bad(
                "read-only skeleton; re-export the file as an explicit --only target",
            ));
        }
        let path = target(shadow, &s.path)?;
        if state
            .original_for_shadow(&s.path)
            .and_then(|p| state.files_by_original.get(p))
            .map_or(false, |r| r.is_binary)
        {
            return Err(restore::opaque_target(&s.path));
        }
        // Compare actual directory entries too: an OS alias must not bypass a
        // recorded read-only name (case folds, short paths, Unicode normalization).
        let mut dir = shadow.to_owned();
        for part in Path::new(&s.path).iter() {
            let child = dir.join(part);
            if child
                .try_exists()
                .map_err(|e| CosveilError::io(&child, e))?
            {
                let mut exact = false;
                for entry in fs::read_dir(&dir).map_err(|e| CosveilError::io(&dir, e))? {
                    if entry?.file_name() == part {
                        exact = true;
                        break;
                    }
                }
                if !exact {
                    return Err(bad("ambiguous spelling of an existing shadow path"));
                }
            }
            dir = child;
        }
        let before = if regular(&path)?.is_some() {
            Some(fs::read(&path).map_err(|e| CosveilError::io(&path, e))?)
        } else {
            None
        };
        let after = s.stage(before.as_deref())?;
        staged.insert(s.path.clone(), Image { before, after });
    }
    Ok(staged)
}
pub(crate) fn publish(
    opts: &RestoreOptions,
    staged: &Staged,
    ops: &[RestoreFileOp],
    before: &BTreeMap<String, Option<Vec<u8>>>,
) -> Result<()> {
    let mut batch = Vec::new();
    let shadow = fs::canonicalize(&opts.shadow_dir)?;
    let repo = fs::canonicalize(&opts.repo_root)?;
    for (p, image) in staged {
        if image.before != image.after {
            batch.push(transaction::Change {
                root: &shadow,
                path: p,
                before: image.before.as_deref(),
                after: image.after.as_deref(),
            });
        }
    }
    for op in ops {
        let name = &op.original_rel_path;
        if target(&repo, name)?.starts_with(&shadow) {
            return Err(bad("restore destination overlaps the shadow"));
        }
        batch.push(transaction::Change {
            root: &repo,
            path: name,
            before: before[name].as_deref(),
            after: op.new_content.as_deref(),
        });
    }
    transaction::publish(&batch)
}
