//! Narrow allowlist for immutable OS directory aliases; shared by both file readers.
use std::path::Path;

pub(crate) fn macos_system_symlink_target(ancestor: &Path) -> Option<&'static str> {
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
pub(crate) fn is_macos_system_root_ancestor(ancestor: &Path, full: &Path) -> bool {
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
