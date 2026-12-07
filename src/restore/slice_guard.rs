//! Non-overridable checks shared by preview and apply, before any restore operation.
use super::*;
use crate::config::ShadowFileRecord;
use std::ffi::OsString;

fn refusal(original: &str, shadow: &str, reason: &str) -> CosveilError {
    CosveilError::Conflict(vec![ConflictItem {
        original_rel_path: original.into(),
        shadow_rel_path: shadow.into(),
        reason: reason.into(),
    }])
}

fn skeleton_conflict(r: &ShadowFileRecord) -> CosveilError {
    refusal(&r.original_path, &r.shadow_path,
        "read-only skeleton content, path or permissions differ from its baseline; re-export it as an explicit --only target to edit it")
}

#[cfg(unix)]
fn link_count(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::symlink_metadata(path)?.nlink())
}
#[cfg(windows)]
use crate::win_file_info::link_count;

/// Do not trust Git stat caching, ignorecase, assume-unchanged or skip-worktree.
/// Compare bytes and exact directory-entry spelling, without ever following links.
pub(super) fn verify_skeletons(shadow: &Path, state: &ShadowExportState) -> Result<()> {
    let mut names: BTreeMap<PathBuf, BTreeSet<OsString>> = BTreeMap::new();
    let mut skeletons = BTreeMap::new();
    for rec in state.files_by_original.values().filter(|r| r.is_skeleton) {
        let fail = || skeleton_conflict(rec);
        let rel = validate_safe_restore_target(&rec.shadow_path)?;
        let file = safe_join(shadow, &rel).map_err(|_| fail())?;
        let mut dir = shadow.to_owned();
        for part in rel.iter() {
            if !names.contains_key(&dir) {
                let entries = fs::read_dir(&dir)
                    .and_then(|it| {
                        it.map(|e| e.map(|v| v.file_name()))
                            .collect::<std::io::Result<_>>()
                    })
                    .map_err(|_| fail())?;
                names.insert(dir.clone(), entries);
            }
            if !names[&dir].contains(part) {
                return Err(fail());
            }
            dir.push(part);
        }
        let meta = fs::symlink_metadata(&file).map_err(|_| fail())?;
        if rec.shadow_readonly.is_none() || (cfg!(unix) && rec.shadow_unix_mode.is_none()) {
            return Err(refusal(&rec.original_path, &rec.shadow_path,
                "legacy skeleton has no permission baseline; retain edits and re-export to a fresh shadow"));
        }
        if !meta.is_file()
            || Some(meta.permissions().readonly()) != rec.shadow_readonly
            || crate::config::shadow_unix_mode(&meta) != rec.shadow_unix_mode
            || sha256_hex(&fs::read(&file).map_err(|_| fail())?) != rec.shadow_sha256
        {
            return Err(fail());
        }
        skeletons.insert(rec.shadow_path.as_bytes(), rec);
    }
    if !skeletons.is_empty() {
        // A staged delete/rename/edit can remain even if someone puts the baseline
        // bytes back in the worktree. Do not treat it as an editable source.
        let staged = run_git_bytes(
            shadow,
            &[
                "diff",
                "--cached",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--name-only",
                "-z",
                &state.baseline_commit,
                "--",
            ],
        )?;
        for name in staged.split(|&b| b == 0) {
            if let Some(rec) = skeletons.get(name) {
                return Err(skeleton_conflict(rec));
            }
        }
    }
    Ok(())
}

/// Lookup by a folded candidate first, then check actual directory casing.
/// A file may not replace an omitted name, descend through it, or cover its
/// descendants. Ignored directories are represented by their root alone.
pub(super) struct ReservedNames<'a> {
    names: BTreeMap<String, Vec<&'a str>>,
    objects: Option<object_guard::Reservations>,
}

impl<'a> ReservedNames<'a> {
    pub(super) fn new(paths: impl Iterator<Item = &'a str>) -> Self {
        let mut map = BTreeMap::new();
        for p in paths {
            map.entry(case_key(p, false))
                .or_insert_with(Vec::new)
                .push(p);
        }
        Self {
            names: map,
            objects: None,
        }
    }
    pub(super) fn overlaps(&mut self, dest: &str, fs: &mut DestinationIdentity) -> Result<bool> {
        if self.names.is_empty() {
            return Ok(false);
        }
        let folded = case_key(dest, false);
        for len in folded
            .match_indices('/')
            .map(|(n, _)| n)
            .chain(std::iter::once(folded.len()))
        {
            if let Some(names) = self.names.get(&folded[..len]) {
                for name in names {
                    if fs.overlapping(dest, name)? {
                        return Ok(true);
                    }
                }
            }
        }
        let prefix = format!("{}/", folded);
        for (_, names) in self
            .names
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
        {
            for name in names {
                if fs.overlapping(dest, name)? {
                    return Ok(true);
                }
            }
        }
        if self.objects.is_none() {
            self.objects = Some(object_guard::Reservations::new(
                fs,
                self.names.values().flatten().copied(),
            )?);
        }
        self.objects.as_ref().unwrap().overlaps(fs, dest)
    }
}

/// A partial baseline is an allowlist for existing originals, NOT evidence that
/// every absent path is available for creation. New files must actually be new.
pub(super) fn verify_changes(
    repo: &Path,
    state: &ShadowExportState,
    vault: &Vault,
    changes: Vec<RawShadowChange>,
) -> Result<(Vec<RawShadowChange>, Vec<ConflictItem>)> {
    let mut eligible = Vec::with_capacity(changes.len());
    let mut collisions = Vec::new();
    let mut identity = DestinationIdentity::new(repo);
    let mut reserved = None;
    #[cfg(unix)]
    let mut writes = BTreeMap::new();
    for change in changes {
        let (source, destination) = match &change {
            RawShadowChange::Modified(p) | RawShadowChange::Deleted(p) => (Some(p), None),
            RawShadowChange::Added(p) => (None, Some(p)),
            RawShadowChange::Renamed { old_path, new_path } => (Some(old_path), Some(new_path)),
        };
        #[cfg(unix)]
        let mut source_write = None;
        if let Some(p) = source {
            let record = state
                .original_for_shadow(p)
                .and_then(|o| state.files_by_original.get(o))
                .ok_or_else(|| refusal(p, p, "source was not in the exported slice"))?;
            if record.is_skeleton {
                return Err(skeleton_conflict(record));
            }
            #[cfg(unix)]
            {
                source_write = Some((record.original_path.clone(), p.clone()));
            }
            if matches!(change, RawShadowChange::Modified(_)) {
                let path = safe_join(repo, &validate_safe_restore_target(&record.original_path)?)?;
                match link_count(&path) {
                    Ok(1) => {}
                    // A slice does not authorize splitting an original hard-link set.
                    Ok(_) => return Err(refusal(&record.original_path, p,
                        "cannot write through a hard link from a slice; separate the original files first")),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(CosveilError::io(&path, e)),
                }
            }
        }
        if let Some(p) = destination {
            let orig = mapper::reverse_map_file_path(p, vault, Some(state));
            if orig.split('/').any(crate::slice::forbidden_component) {
                return Err(refusal(&orig, p, "unsafe or ambiguous slice destination"));
            }
            if let Some(rec) = state.files_by_original.get(&orig) {
                if rec.is_skeleton {
                    return Err(skeleton_conflict(rec));
                }
            }
            // Linked ancestors are a preflight refusal. Inspect the leaf separately
            // so even a dangling link is an occupied entry, not a vacant filename.
            let dest = review::destination(repo, &validate_safe_restore_target(&orig)?)?;
            let omitted = state.omitted_paths.as_ref().ok_or_else(|| refusal(&orig, p,
                "legacy slice has no omitted-path inventory; re-export before adding or renaming files"))?;
            let names = reserved.get_or_insert_with(|| {
                ReservedNames::new(
                    omitted.iter().map(String::as_str).chain(
                        state
                            .files_by_original
                            .values()
                            .filter(|r| r.is_skeleton)
                            .map(|r| r.original_path.as_str()),
                    ),
                )
            });
            if names.overlaps(&orig, &mut identity)? {
                return Err(refusal(
                    &orig,
                    p,
                    "destination overlaps an original path reserved at slice export",
                ));
            }
            match fs::symlink_metadata(&dest) {
                Ok(_) => {
                    // Never open, hash or diff an out-of-slice preimage. Keep checking
                    // directory aliases, but this leaf is not a prospective write.
                    #[cfg(unix)]
                    if let Some((parent, _)) = orig.rsplit_once('/') {
                        writes.entry(parent.to_owned()).or_insert_with(|| p.clone());
                    }
                    collisions.push(ConflictItem {
                        original_rel_path: orig,
                        shadow_rel_path: p.clone(),
                        reason: "New or renamed slice file collides with an existing original entry; --force cannot overwrite it. Rename the file in the shadow.".into(),
                    });
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(CosveilError::io(&dest, e)),
            }
            #[cfg(unix)]
            writes.insert(orig, p.clone());
        }
        #[cfg(unix)]
        writes.extend(source_write); // a blocked rename won't remove its source
        eligible.push(change);
    }
    #[cfg(unix)]
    super::mount_guard::verify(repo, state, &writes)?;
    Ok((eligible, collisions))
}
