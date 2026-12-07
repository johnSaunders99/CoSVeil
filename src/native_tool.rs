//! Shared by both isolated manifests; resolution never consults a checkout implicitly.
#[cfg(unix)]
use std::io::Read;
use std::{
    env,
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
};

fn error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(crate) fn companion(
    explicit: Option<&Path>,
    current: &Path,
    name: &str,
) -> io::Result<PathBuf> {
    let paths = env::var_os("PATH").unwrap_or_default();
    if let Some(exe) = explicit {
        return executable(exe, &paths, false);
    }
    let name = format!("{}{}", name, env::consts::EXE_SUFFIX);
    let sibling = current.with_file_name(&name);
    match std::fs::symlink_metadata(&sibling) {
        Ok(_) => executable(&sibling, &paths, false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            executable(Path::new(&name), &paths, false)
        }
        Err(e) => Err(e),
    }
}

// Resolve bare names from explicit, absolute PATH directories, not Windows'
// implicit current-directory search. Use the trusted program's directory as
// its cwd so that providers don't auto-load modules/config from the checkout.
pub(crate) fn executable(path: &Path, paths: &OsStr, scripts: bool) -> io::Result<PathBuf> {
    #[cfg(not(unix))]
    let _ = scripts;
    let bare = !path.is_absolute();
    // Use the spelling as supplied: "./tool" and drive-relative paths are
    // not bare names. Never anchor a persistent setting to a checkout.
    if bare && path.file_name() != Some(path.as_os_str()) {
        return Err(error(
            "executable must be an absolute path or a bare executable name on PATH",
        ));
    }
    #[cfg(windows)]
    let requested = if bare && path.extension().is_none() {
        path.with_extension("exe")
    } else if windows_exe(path) {
        path.to_path_buf()
    } else {
        return Err(error(
            "executable on Windows must be a native .exe executable",
        ));
    };
    #[cfg(not(windows))]
    let requested = path.to_path_buf();
    let selected = if bare {
        env::split_paths(paths)
            .filter(|root| root.is_absolute())
            .map(|root| root.join(&requested))
            .find(|p| is_executable(p))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "executable not found on PATH")
            })?
    } else {
        requested
    };
    let canonical = std::fs::canonicalize(&selected)?;
    #[cfg(windows)]
    if !windows_exe(&canonical) {
        return Err(error("canonical executable must have the .exe extension"));
    }
    if !is_executable(&canonical) {
        return Err(error("executable not found"));
    }
    if shell(&selected) || shell(&canonical) {
        return Err(error(
            "refusing a shell; choose a trusted executable directly",
        ));
    }
    #[cfg(unix)]
    {
        // An early diagnostic only. The kernel execve call, not a file
        // signature, enforces the absence of a shell fallback.
        let mut header = Vec::with_capacity(256);
        std::fs::File::open(&canonical)
            .and_then(|f| f.take(256).read_to_end(&mut header))
            .map_err(|_| error("could not inspect executable image"))?;
        if !unix_image(&header, scripts) {
            return Err(error(if scripts {
                "use a native provider or specify its non-shell interpreter explicitly"
            } else {
                "select a native companion executable, not a script"
            }));
        }
    }
    Ok(canonical)
}

#[cfg(windows)]
fn windows_exe(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map_or(false, |e| e.eq_ignore_ascii_case("exe"))
}

fn shell(p: &Path) -> bool {
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let name = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".com"))
        .unwrap_or(&name);
    matches!(
        name,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "csh"
            | "tcsh"
            | "fish"
            | "cmd"
            | "command"
            | "powershell"
            | "pwsh"
    )
}

#[cfg(any(unix, test))]
fn unix_image(header: &[u8], scripts: bool) -> bool {
    // ELF; Mach-O thin and universal (32/64 bit, either byte order).
    let magic = header
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes);
    if matches!(
        magic,
        Some(
            0x7f454c46
                | 0xfeedface
                | 0xcefaedfe
                | 0xfeedfacf
                | 0xcffaedfe
                | 0xcafebabe
                | 0xbebafeca
                | 0xcafebabf
                | 0xbfbafeca
        )
    ) {
        return true;
    }
    if !scripts {
        return false;
    }
    let line = header.strip_prefix(b"#!").and_then(|rest| {
        rest.iter()
            .position(|b| *b == b'\n')
            .and_then(|end| std::str::from_utf8(&rest[..end]).ok())
    });
    let mut words = line.unwrap_or("").split_ascii_whitespace();
    let interpreter = Path::new(words.next().unwrap_or(""));
    if !interpreter.starts_with("/") || shell(interpreter) {
        return false;
    }
    if interpreter.file_name().and_then(|s| s.to_str()) == Some("env") {
        // Only the plain "#!/usr/bin/env program" form; no env -S command language.
        return words.next().map_or(false, |p| {
            !p.starts_with('-') && !p.contains('=') && !shell(Path::new(p))
        }) && words.next().is_none();
    }
    true
}

fn is_executable(path: &Path) -> bool {
    path.metadata().map_or(false, |m| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            m.is_file() && m.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            m.is_file()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unix_launch_accepts_native_images_and_direct_non_shell_shebangs_only() {
        assert!(unix_image(b"\x7fELF", false));
        assert!(!unix_image(b"#!/usr/bin/python3\n", false));
        for h in [
            &b"\x7fELF"[..],
            b"\xcf\xfa\xed\xfe",
            b"#!/usr/bin/env python3\n",
            b"#!/usr/bin/python3 -I\n",
        ] {
            assert!(unix_image(h, true));
        }
        for h in [
            &b"plain executable text"[..],
            b"#!/bin/sh\n",
            b"#!/usr/bin/env bash\n",
            b"#!/usr/bin/env -S sh\n",
            b"#!",
        ] {
            assert!(!unix_image(h, true));
        }
    }
}
