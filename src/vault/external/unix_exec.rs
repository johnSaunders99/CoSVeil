//! Launch the validated pathname with execve, not execvp (which may invoke a
//! shell on ENOEXEC). Command still owns pipe setup, chdir and error reporting.
use super::{OPEN_ENV, SEAL_ENV};
use crate::vault::DEFAULT_ENV;
use std::{ffi::CString, os::raw::c_char, ptr};
use zeroize::Zeroize;

/// An immutable, NULL-terminated C string table. The Vecs may move, but
/// neither the pointed-to CString buffers nor their pointer array can relocate.
struct StringTable {
    owned: Vec<CString>,
    pointers: Vec<*const c_char>,
}

// SAFETY: Every non-null pointer refers into a CString owned by this table;
// moving the table moves handles, not allocations. Its only accessor is
// read-only and the table stays alive throughout execve.
unsafe impl Send for StringTable {}
unsafe impl Sync for StringTable {}

impl StringTable {
    fn new(owned: Vec<CString>) -> Self {
        let pointers = owned
            .iter()
            .map(|s| s.as_ptr())
            .chain(std::iter::once(ptr::null()))
            .collect();
        Self { owned, pointers }
    }

    fn as_ptr(&self) -> *const *const c_char {
        self.pointers.as_ptr()
    }
}

impl Drop for StringTable {
    fn drop(&mut self) {
        for value in self.owned.drain(..) {
            value.into_bytes_with_nul().zeroize();
        }
    }
}

fn env_entry(key: &[u8], value: &[u8]) -> Option<CString> {
    if [SEAL_ENV, OPEN_ENV, DEFAULT_ENV]
        .iter()
        .any(|s| key == s.as_bytes())
        || key.contains(&0)
        || value.contains(&0)
    {
        return None;
    }
    let mut entry = Vec::with_capacity(key.len() + 1 + value.len());
    entry.extend_from_slice(key);
    entry.push(b'=');
    entry.extend_from_slice(value);
    CString::new(entry).ok()
}

#[cfg(unix)]
pub(super) fn install(command: &mut std::process::Command) -> crate::types::Result<()> {
    use std::{
        env, io,
        os::unix::{ffi::OsStrExt, process::CommandExt},
    };

    let c_string = |s: &std::ffi::OsStr| {
        CString::new(s.as_bytes())
            .map_err(|_| super::error("external provider arguments must be NUL-free"))
    };
    let exe = c_string(command.get_program())?;
    let mut args = vec![exe.clone()];
    for arg in command.get_args() {
        args.push(c_string(arg)?);
    }
    let argv = StringTable::new(args);
    let envp = StringTable::new(
        env::vars_os()
            .filter_map(|(key, value)| env_entry(key.as_bytes(), value.as_bytes()))
            .collect(),
    );

    // SAFETY: Allocate and snapshot everything above, in the parent. std
    // has already set up cwd and fds in the child. execve is async-signal-safe;
    // it either replaces the process or returns errno. Never return Ok (which
    // would let std continue to execvp), allocate, log, panic or take a lock.
    unsafe {
        command.pre_exec(move || {
            libc::execve(exe.as_ptr(), argv.as_ptr(), envp.as_ptr());
            Err(io::Error::last_os_error())
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_is_byte_preserving_sanitized_and_null_terminated() {
        let kept = env_entry(b"TEST", b"\xff=a b").unwrap();
        assert_eq!(kept.as_bytes(), b"TEST=\xff=a b");
        for name in [SEAL_ENV, OPEN_ENV, DEFAULT_ENV] {
            assert!(env_entry(name.as_bytes(), b"private").is_none());
        }
        assert!(env_entry(b"BAD\0NAME", b"v").is_none());
        assert!(env_entry(b"NAME", b"v\0").is_none());
        let table = StringTable::new(vec![kept]);
        // Both the backing allocation and the pointer array survive a move.
        let bytes = table.owned[0].as_ptr();
        let entries = table.as_ptr();
        let moved = Box::new(table);
        assert_eq!(moved.as_ptr(), entries);
        assert_eq!(moved.pointers, [bytes, ptr::null()]);
        assert_eq!(StringTable::new(vec![]).pointers, [ptr::null()]);
    }
}
