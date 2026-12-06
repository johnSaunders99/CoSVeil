//! Publish a complete sibling, never truncate an existing inode. A new path
//! also uses no-clobber publication, so a failed write doesn't leave half a file.
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Destination {
    Existing,
    New,
    Either,
}

pub(crate) fn publish(path: &Path, bytes: &[u8], mode: Destination) -> io::Result<()> {
    let old = match fs::symlink_metadata(path) {
        Ok(_) if mode == Destination::New => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "restore destination already exists",
            ))
        }
        Ok(m) if m.is_file() && !crate::init::metadata_is_symlink_or_reparse(&m) => {
            // Directory write permission is not permission to edit a read-only file.
            OpenOptions::new().write(true).open(path)?;
            Some(m)
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular restore destination",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound && mode != Destination::Existing => None,
        Err(e) => return Err(e),
    };
    let parent = path.parent().unwrap_or(Path::new("."));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // New files keep the ordinary creation mode/umask. An existing file's
        // replacement stays private until the original mode has been restored.
        opts.mode(if old.is_some() { 0o600 } else { 0o666 });
    }
    let mut temp = tempfile::Builder::new().make_in(parent, |p| opts.open(p))?;
    temp.write_all(bytes)?;
    #[cfg(unix)]
    if let Some(ref m) = old {
        use std::os::unix::fs::MetadataExt;
        let t = temp.as_file().metadata()?;
        if (m.uid(), m.gid()) != (t.uid(), t.gid()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot preserve original file owner/group on replacement",
            ));
        }
        temp.as_file().set_permissions(m.permissions())?;
    }
    temp.as_file().sync_all()?;
    let ready = temp.into_temp_path();
    if old.is_none() {
        return ready.persist_noclobber(path).map_err(|e| e.error);
    }
    #[cfg(windows)]
    {
        // ReplaceFileW preserves the destination's DACL and existing NTFS
        // named streams; a plain MoveFileEx/rename would discard them.
        replace_windows(path, &ready)
    }
    #[cfg(not(windows))]
    ready.persist(path).map_err(|e| e.error)
}

#[cfg(windows)]
fn replace_windows(path: &Path, ready: &Path) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    #[link(name = "kernel32")]
    extern "system" {
        fn ReplaceFileW(
            old: *const u16,
            new: *const u16,
            backup: *const u16,
            flags: u32,
            exclude: *mut c_void,
            reserved: *mut c_void,
        ) -> i32;
    }
    // Both files exist; canonical paths support long paths on MSRV Windows.
    fn wide(p: &Path) -> io::Result<Vec<u16>> {
        Ok(fs::canonicalize(p)?
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect())
    }
    let old = wide(path)?;
    let new = wide(ready)?;
    // SAFETY: NUL-terminated paths live through the call. No backup, merge
    // bypass or reserved parameters. The caller's TempPath cleans up on error.
    if unsafe {
        ReplaceFileW(
            old.as_ptr(),
            new.as_ptr(),
            ptr::null(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
