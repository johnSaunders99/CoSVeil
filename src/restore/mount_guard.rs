//! A bind mount need not add a hard link. Compare the current identities of
//! known in-repo directory entries before *any* slice write, including renames
//! and deletes. Replacing a file atomically does not detach a shared directory.
use super::*;

type Id = (u64, u64); // device, inode

fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::once("")
        .chain(path.match_indices('/').map(move |(i, _)| &path[..i]))
        .chain(std::iter::once(path))
}

fn inspect<'a>(
    inventory: impl Iterator<Item = &'a str>,
    writes: &'a BTreeMap<String, String>,
    mut entry: impl FnMut(&str) -> Result<Option<(Id, bool)>>,
) -> Result<()> {
    if writes.is_empty() {
        return Ok(());
    }
    let mut touched = BTreeMap::new();
    for (dst, shadow) in writes {
        for part in ancestors(dst) {
            touched.insert(part, (dst, shadow));
        }
    }
    let mut paths = BTreeSet::new();
    for path in inventory.chain(writes.keys().map(String::as_str)) {
        if path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == ".." || s.contains('\\'))
        {
            return Err(CosveilError::Config("invalid slice inventory path".into()));
        }
        paths.extend(ancestors(path));
    }
    let mut directories = BTreeSet::new();
    let mut seen = BTreeMap::new();
    // Parents sort first. Never stat a descendant of a link, missing path,
    // non-directory, or private metadata directory.
    for path in paths {
        let parent = path.rsplit_once('/').map_or("", |(p, _)| p);
        if !path.is_empty() && !directories.contains(parent) {
            continue;
        }
        if let Some((id, dir)) = entry(path)? {
            if let Some(other) = seen.insert(id, path) {
                if let Some((original, shadow)) = touched.get(path).or_else(|| touched.get(other)) {
                    return Err(CosveilError::Conflict(vec![ConflictItem {
                        original_rel_path: (*original).clone(), shadow_rel_path: (*shadow).clone(),
                        reason: format!("slice write crosses aliased directory entries '{}' and '{}' (same device and inode)", other, path),
                    }]));
                }
            }
            if dir && !is_meta_path(path) {
                directories.insert(path);
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn verify(
    repo: &Path,
    state: &ShadowExportState,
    writes: &BTreeMap<String, String>,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if state.omitted_paths.is_none() {
        if let Some((original, shadow)) = writes.iter().next() {
            return Err(CosveilError::Conflict(vec![ConflictItem {
                original_rel_path: original.clone(), shadow_rel_path: shadow.clone(),
                reason: "legacy slice has no inventory to check Unix path aliases; retain edits and re-export to a fresh shadow".into(),
            }]));
        }
    }
    let names = state
        .files_by_original
        .keys()
        .chain(state.omitted_paths.iter().flatten())
        .map(String::as_str);
    inspect(names, writes, |rel| {
        let path = repo.join(rel);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() || m.is_dir() => Ok(Some(((m.dev(), m.ino()), m.is_dir()))),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CosveilError::io(&path, e)),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_directory_identity_blocks_edits_and_creations_even_if_the_leaf_is_gone() {
        let inventory = ["mirror/note.txt", "work/note.txt", "separate.txt"];
        for edited in ["work/note.txt", "work/new.txt", "separate.txt"] {
            let mut writes = BTreeMap::new();
            writes.insert(edited.into(), edited.into());
            let result = inspect(inventory.iter().copied(), &writes, |path| {
                Ok(match path {
                    "" => Some(((3, 1), true)),
                    "mirror" | "work" => Some(((3, 2), true)),
                    // Same inode number on another device is not an alias.
                    "separate.txt" => Some(((4, 2), false)),
                    _ => None,
                })
            });
            if edited == "separate.txt" {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(CosveilError::Conflict(_))));
            }
        }
    }
}
