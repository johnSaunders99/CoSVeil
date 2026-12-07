//! Review the actual before/after images, not their (potentially lossy) display diffs.
use super::*;

pub(super) enum Occupied {
    Vacant,
    Regular(Vec<u8>),
    NonRegular,
}

/// Check every ancestor as usual; inspect the final entry itself, never its link target.
/// Publication still uses safe_join on the *entire* path.
pub(super) fn destination(root: &Path, validated: &Path) -> Result<PathBuf> {
    let parent = validated
        .parent()
        .ok_or_else(|| CosveilError::Config("missing restore destination parent".into()))?;
    let name = validated
        .file_name()
        .ok_or_else(|| CosveilError::Config("missing restore destination name".into()))?;
    Ok(safe_join(root, parent)?.join(name))
}

pub(super) fn read_occupied(path: &Path) -> Result<Occupied> {
    use std::io::Read;
    let io = |e| CosveilError::io(path, e);
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Occupied::Vacant),
        Err(e) => return Err(CosveilError::io(path, e)),
    };
    // Do not open a directory, device, link or multiply-linked regular file for
    // a preimage. It is a reviewable obstacle, never an overridable drift conflict.
    let regular = |m: &fs::Metadata| m.is_file() && !crate::init::metadata_is_symlink_or_reparse(m);
    if !regular(&meta) {
        return Ok(Occupied::NonRegular);
    }
    let mut opts = fs::File::options();
    opts.read(true);
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(unix)]
    let before = {
        if meta.nlink() != 1 {
            return Ok(Occupied::NonRegular);
        }
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        (meta.dev(), meta.ino())
    };
    #[cfg(windows)]
    use crate::win_file_info::handle;
    #[cfg(windows)]
    let before = {
        use std::os::windows::fs::OpenOptionsExt;
        let entry = handle::open_attributes(path).map_err(io)?;
        if !regular(&entry.metadata().map_err(io)?) || handle::link_count(&entry).map_err(io)? != 1
        {
            return Ok(Occupied::NonRegular);
        }
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        handle::identity(&entry).map_err(io)?
    };
    let mut file = opts.open(path).map_err(io)?;
    let opened = file.metadata().map_err(io)?;
    #[cfg(unix)]
    let (id, links) = ((opened.dev(), opened.ino()), opened.nlink());
    #[cfg(windows)]
    let (id, links) = (
        handle::identity(&file).map_err(io)?,
        handle::link_count(&file).map_err(io)?,
    );
    if !regular(&opened) || links != 1 {
        return Ok(Occupied::NonRegular);
    }
    if id != before {
        return Err(CosveilError::Config(
            "destination changed while opening its preimage; preview again".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io)?;
    Ok(Occupied::Regular(bytes))
}

pub(super) fn blocked_destination(
    original: String,
    shadow: String,
    from: Option<&str>,
) -> ConflictItem {
    let action = match from {
        Some(src) => format!("rename '{}' to '{}'", src, original),
        None => format!("create '{}'", original),
    };
    ConflictItem { original_rel_path: original, shadow_rel_path: shadow,
        reason: format!("cannot {}: occupied destination is not a single-link regular file; --force cannot replace it", action) }
}

pub(super) fn addition_diff(
    name: &str,
    old: Option<&[u8]>,
    after: &[u8],
    text: Option<&str>,
) -> String {
    match old {
        None => match text {
            Some(new) => make_unified_diff("/dev/null", name, "", new),
            None => format!("Binary file {} added\n", name),
        },
        Some(old) => {
            if let Some(new) = text {
                if let Some(previous) = decode_text_utf8_or_utf16(old) {
                    if previous != new {
                        return make_unified_diff(name, name, &previous, new);
                    }
                }
            }
            // Binary or encoding-only overwrite: a text diff would hide the replacement.
            format!(
                "Replace {}: {} bytes (SHA-256 {}) -> {} bytes (SHA-256 {})\n",
                name,
                old.len(),
                sha256_hex(old),
                after.len(),
                sha256_hex(after)
            )
        }
    }
}

pub(super) fn digest(
    baseline: &str,
    force: bool,
    conflicts: &[ConflictItem],
    ops: &[RestoreFileOp],
    before: &BTreeMap<String, String>,
    staged: Option<&crate::ingest::Staged>,
) -> Result<String> {
    let mut changes = Vec::with_capacity(ops.len());
    for op in ops {
        let (kind, source) = match &op.kind {
            FileChangeKind::Added => ("add", None),
            FileChangeKind::Deleted => ("delete", None),
            FileChangeKind::Modified => ("modify", None),
            FileChangeKind::Renamed {
                from_shadow,
                from_original,
            } => (
                "rename",
                Some((from_shadow, from_original, before.get(from_original))),
            ),
        };
        changes.push((
            &op.original_rel_path,
            &op.shadow_rel_path,
            kind,
            source,
            before.get(&op.original_rel_path),
            op.new_content.as_deref().map(sha256_hex),
        ));
    }
    changes.sort_unstable();
    let mut conflicts: Vec<_> = conflicts
        .iter()
        .map(|c| (&c.original_rel_path, &c.shadow_rel_path, &c.reason))
        .collect();
    conflicts.sort_unstable();
    // An ingest can change the shadow even when reverse mapping is a no-op.
    // None (restore), an absent file, and a file with zero bytes are distinct.
    let shadow = staged.map(|images| {
        images
            .iter()
            .map(|(path, i)| {
                (
                    path,
                    i.before.as_deref().map(sha256_hex),
                    i.after.as_deref().map(sha256_hex),
                )
            })
            .collect::<Vec<_>>()
    });
    // JSON tuples provide deterministic framing for arbitrary paths and reasons.
    let bytes = serde_json::to_vec(&(
        "cosveil.review.v1",
        baseline,
        force,
        changes,
        conflicts,
        shadow,
    ))
    .map_err(|e| CosveilError::Other(e.to_string()))?;
    Ok(sha256_hex(&bytes))
}
