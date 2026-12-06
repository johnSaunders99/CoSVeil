//! Guard caller-selected output separately from CoSVeil's own metadata writes.
use crate::config::atomic_write;
use crate::init::{is_symlink_or_reparse, normalize_path_for_guard};
use crate::types::{CosveilError, Result};
use std::path::{Component, Path, PathBuf};

fn absolute(path: &Path) -> Result<PathBuf> {
    Ok(std::env::current_dir()?.join(path))
}

fn macos_system_symlink_target(ancestor: &Path) -> Option<&'static str> {
    match ancestor.to_str() {
        Some("/var") => Some("private/var"),
        Some("/tmp") => Some("private/tmp"),
        Some("/etc") => Some("private/etc"),
        _ => None,
    }
}

/// macOS ships immutable root-level OS symlinks (`/var` -> `private/var`,
/// `/tmp` -> `private/tmp`, `/etc` -> `private/etc`). Allow those exact system
/// ancestors so paths under `$TMPDIR` (`/var/folders/...`) or `/tmp/...` work
/// on macOS, while still rejecting every other symlink anywhere in the path.
fn is_macos_system_root_ancestor(ancestor: &Path, full: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if ancestor == full {
            return false;
        }
        let expected = match macos_system_symlink_target(ancestor) {
            Some(target) => target,
            None => return false,
        };
        std::fs::read_link(ancestor).map_or(false, |target| target == Path::new(expected))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (ancestor, full, macos_system_symlink_target(ancestor));
        false
    }
}

/// Check the path as supplied *before* canonicalization can hide a linked ancestor.
/// A denied ancestor is an error, never evidence that the rest of the path is safe.
pub(crate) fn reject_links(path: &Path) -> Result<()> {
    // The running process already has its working directory. Do not turn a
    // relative destination into a request to inspect the user's home/drive.
    let components: Vec<_> = path.ancestors().collect();
    for p in components.into_iter().rev() {
        // Windows drive roots cannot themselves be an NTFS directory junction.
        if !p.as_os_str().is_empty()
            && p.parent().is_some()
            && !is_macos_system_root_ancestor(p, path)
            && is_symlink_or_reparse(p)?
        {
            return Err(CosveilError::Config(format!(
                "refusing symlink or reparse point in '{}'",
                path.display()
            )));
        }
    }
    Ok(())
}

fn private_component(path: &Path) -> bool {
    path.components().any(|p| match p {
        Component::Normal(n) => {
            let n = n.to_string_lossy();
            let name = n.trim_end_matches(&[' ', '.'][..]);
            name.eq_ignore_ascii_case(".git")
                || name.eq_ignore_ascii_case(".cosveil")
                || (cfg!(windows) && n.contains(':'))
        }
        _ => false,
    })
}

// Canonical spelling handles new files as well as ordinary aliases. A second
// name for an existing file (hard link, case-insensitive filesystem) must also match.
fn same_existing(a: &Path, b: &Path) -> Result<bool> {
    let meta = |path: &Path| match std::fs::metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CosveilError::io(path, e)),
    };
    match (meta(a)?, meta(b)?) {
        (Some(ma), Some(mb)) if ma.is_dir() == mb.is_dir() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
            }
            #[cfg(windows)]
            {
                Ok(
                    crate::win_file_info::file_id(a).map_err(|e| CosveilError::io(a, e))?
                        == crate::win_file_info::file_id(b).map_err(|e| CosveilError::io(b, e))?,
                )
            }
            #[cfg(not(any(unix, windows)))]
            {
                Ok(false)
            }
        }
        _ => Ok(false),
    }
}

fn same_path(a: &Path, b: &Path) -> Result<bool> {
    Ok(normalize_path_for_guard(a) == normalize_path_for_guard(b) || same_existing(a, b)?)
}

pub(crate) fn check_prompt_input(path: &Path, repo: &Path) -> Result<()> {
    reject_links(path)?;
    let resolved = normalize_path_for_guard(path);
    let reserved = |p: &Path| {
        p.file_name().map_or(false, |name| {
            let n = name.to_string_lossy();
            let name = n.trim_end_matches(&[' ', '.'][..]);
            name.eq_ignore_ascii_case("vault.json")
                || name.eq_ignore_ascii_case("shadow-state.json")
        })
    };
    if private_component(&absolute(path)?)
        || private_component(Path::new(&resolved))
        || reserved(path)
        || reserved(Path::new(&resolved))
    {
        return Err(CosveilError::Config(
            "private metadata cannot be a prompt input".into(),
        ));
    }
    for private in [
        crate::config::vault_path(repo),
        crate::config::config_path(repo),
        crate::config::shadow_state_path(repo),
    ] {
        if same_path(path, &private)? {
            return Err(CosveilError::Config(
                "private metadata cannot be a prompt input".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_destination(
    path: &Path,
    inputs: &[Option<&Path>],
    trees: &[&Path],
) -> Result<()> {
    reject_links(path)?;
    let resolved = normalize_path_for_guard(path);
    if path.file_name().is_none()
        || private_component(&absolute(path)?)
        || private_component(Path::new(&resolved))
    {
        return Err(CosveilError::Config(
            "output must be a file outside private metadata".into(),
        ));
    }
    for input in inputs.iter().flatten() {
        if same_path(path, input)? {
            return Err(CosveilError::Config(
                "output must be distinct from the input".into(),
            ));
        }
    }
    for root in trees {
        let root_key = normalize_path_for_guard(root);
        if Path::new(&resolved).starts_with(Path::new(&root_key)) {
            return Err(CosveilError::Config(
                "output must be outside the audited or shareable tree".into(),
            ));
        }
        // On a case-insensitive Unix volume canonical paths can differ in
        // spelling. Compare directory identities as well, not string prefixes.
        #[cfg(unix)]
        for ancestor in Path::new(&resolved).ancestors() {
            if same_existing(ancestor, root)? {
                return Err(CosveilError::Config(
                    "output must be outside the audited or shareable tree".into(),
                ));
            }
        }
    }
    if path.exists() && !path.is_file() {
        return Err(CosveilError::Config("output is not a regular file".into()));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.is_dir() {
            return Err(CosveilError::Config(
                "output parent must be an existing directory".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn write(
    path: &Path,
    bytes: &[u8],
    inputs: &[Option<&Path>],
    trees: &[&Path],
) -> Result<()> {
    check_destination(path, inputs, trees)?;
    atomic_write(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_system_root_allowlist_is_strictly_bounded() {
        assert_eq!(macos_system_symlink_target(Path::new("/var")), Some("private/var"));
        assert_eq!(macos_system_symlink_target(Path::new("/tmp")), Some("private/tmp"));
        assert_eq!(macos_system_symlink_target(Path::new("/etc")), Some("private/etc"));
        for other in ["/var/folders", "/tmp/work", "/private/var", "var", "/Users/dev"] {
            assert_eq!(macos_system_symlink_target(Path::new(other)), None);
        }
        #[cfg(target_os = "macos")]
        {
            let dir = tempfile::TempDir::new().unwrap();
            let file = dir.path().join("patch.diff");
            std::fs::write(&file, b"ok").unwrap();
            assert!(reject_links(&file).is_ok());
            assert!(reject_links(Path::new("/var")).is_err());
            let link = dir.path().join("alias.diff");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(reject_links(&link).is_err());
        }
    }
}
