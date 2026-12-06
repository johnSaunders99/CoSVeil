//! Trusted operator configuration only. The envelope supplies *only* stdin;
//! no repository metadata participates in program selection, argv or cwd.
#[cfg(any(unix, test))]
mod unix_exec;

use super::envelope::MAX_PAYLOAD;
use crate::crypto::Secret;
use crate::types::{CosveilError, Result};
use std::{
    env,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
};

pub(crate) const SEAL_ENV: &str = "COSVEIL_VAULT_SEAL_CMD";
pub(crate) const OPEN_ENV: &str = "COSVEIL_VAULT_OPEN_CMD";
const MAX_STDERR: usize = 8 * 1024;

fn error(msg: &str) -> CosveilError {
    CosveilError::Vault(msg.into())
}

fn environment_argv(name: &str, raw: String) -> Result<Vec<String>> {
    if raw.trim_start().starts_with('[') {
        let raw = Secret(raw);
        serde_json::from_str(&raw.0)
            .map_err(|_| error(&format!("{} must be a JSON array of strings", name)))
    } else {
        Ok(vec![raw]) // One literal path, including spaces. Never split or unquote it.
    }
}

/// No Debug or Display: arguments may contain private paths or key identifiers.
pub(super) struct Provider {
    exe: PathBuf,
    args: Secret<Vec<String>>,
}

impl Provider {
    pub(super) fn select(name: &str, exe: Option<&str>, args: &[String]) -> Result<Self> {
        let argv = if let Some(exe) = exe {
            let mut argv = vec![exe.to_owned()];
            argv.extend_from_slice(args);
            argv
        } else {
            let raw = env::var(name).map_err(|_| {
                error(&format!(
                    "set {} to a provider executable or a JSON argv array",
                    name
                ))
            })?;
            environment_argv(name, raw)?
        };
        let mut argv = Secret(argv);
        if argv.0.first().map_or(true, |s| s.trim().is_empty())
            || argv.0.iter().any(|s| s.contains('\0'))
        {
            return Err(error(
                "external provider needs a nonempty executable and NUL-free arguments",
            ));
        }
        let exe = executable(Path::new(&argv.0.remove(0)))?;
        Ok(Self { exe, args: argv })
    }

    /// Write/close stdin and drain both output pipes concurrently. On overflow
    /// or I/O failure, kill and reap the direct child before returning. Never
    /// log its output, arguments, or provider-controlled error messages.
    pub(super) fn run(&self, input: &[u8]) -> Result<Secret<Vec<u8>>> {
        if input.len() > MAX_PAYLOAD {
            return Err(error("external vault input exceeds 64 MiB"));
        }
        let mut command = Command::new(&self.exe);
        command
            .args(&self.args.0)
            .current_dir(self.exe.parent().expect("absolute executable path"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        unix_exec::install(&mut command)?;
        #[cfg(not(unix))]
        command
            .env_remove(SEAL_ENV)
            .env_remove(OPEN_ENV)
            .env_remove(super::DEFAULT_ENV);
        let mut child = command
            .spawn()
            .map_err(|_| error("could not start external vault provider"))?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        let (tx, rx) = mpsc::channel();
        let mut failure = None;
        let mut output = None;
        thread::scope(|s| {
            let writer = tx.clone();
            s.spawn(move || {
                let result = stdin.write_all(input);
                drop(stdin); // Some providers wait for EOF before they emit any bytes.
                let _ = writer.send(
                    result
                        .map(|_| None)
                        .map_err(|_| error("external provider did not accept its input")),
                );
            });
            let reader = tx.clone();
            s.spawn(move || {
                let mut bytes = Secret(Vec::new());
                let result = drain(
                    stdout,
                    MAX_PAYLOAD,
                    |part| bytes.0.extend_from_slice(part),
                    "external provider stdout exceeds 64 MiB",
                );
                let _ = reader.send(result.map(|_| Some(bytes)));
            });
            s.spawn(move || {
                let result = drain(
                    stderr,
                    MAX_STDERR,
                    |_| {},
                    "external provider stderr exceeds 8 KiB",
                );
                let _ = tx.send(result.map(|_| None));
            });
            for event in rx {
                match event {
                    Ok(Some(bytes)) => output = Some(bytes),
                    Err(e) if failure.is_none() => {
                        failure = Some(e);
                        let _ = child.kill();
                    }
                    _ => {}
                }
            }
        });
        let status = child
            .wait()
            .map_err(|_| error("could not wait for external vault provider"))?;
        if let Some(e) = failure {
            return Err(e);
        }
        if !status.success() {
            return Err(error("external vault provider exited unsuccessfully"));
        }
        output
            .filter(|buf| !buf.0.is_empty())
            .ok_or_else(|| error("external vault provider returned empty output"))
    }
}

// Resolve bare names from explicit, absolute PATH directories, not Windows'
// implicit current-directory search. Use the trusted program's directory as
// its cwd so that providers don't auto-load modules/config from the checkout.
fn executable(path: &Path) -> Result<PathBuf> {
    let bare = !path.is_absolute();
    // Use the spelling as supplied: "./tool" and drive-relative paths are
    // not bare names. Never anchor a persistent setting to a checkout.
    if bare && path.file_name() != Some(path.as_os_str()) {
        return Err(error(
            "external provider must be an absolute path or a bare executable name on PATH",
        ));
    }
    #[cfg(windows)]
    let requested = if bare && path.extension().is_none() {
        path.with_extension("exe")
    } else if windows_exe(path) {
        path.to_path_buf()
    } else {
        return Err(error(
            "external provider on Windows must be a native .exe executable",
        ));
    };
    #[cfg(not(windows))]
    let requested = path.to_path_buf();
    let selected = if bare {
        env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .filter(|root| root.is_absolute())
            .map(|root| root.join(&requested))
            .find(|p| is_executable(p))
            .ok_or_else(|| error("external vault provider executable not found on PATH"))?
    } else {
        requested
    };
    let canonical = std::fs::canonicalize(&selected)
        .map_err(|_| error("external vault provider executable not found"))?;
    #[cfg(windows)]
    if !windows_exe(&canonical) {
        return Err(error(
            "canonical external provider must have the .exe extension",
        ));
    }
    if !is_executable(&canonical) {
        return Err(error("external vault provider executable not found"));
    }
    if shell(&selected) || shell(&canonical) {
        return Err(error(
            "a shell is not a vault provider; choose a trusted executable directly",
        ));
    }
    #[cfg(unix)]
    {
        // An early diagnostic only. The kernel execve call, not a file
        // signature, enforces the absence of a shell fallback.
        let mut header = Vec::with_capacity(256);
        std::fs::File::open(&canonical)
            .and_then(|f| f.take(256).read_to_end(&mut header))
            .map_err(|_| error("could not inspect external provider executable"))?;
        if !unix_image(&header) {
            return Err(error(
                "use a native provider or specify its non-shell interpreter explicitly",
            ));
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
fn unix_image(header: &[u8]) -> bool {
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

fn drain(
    mut pipe: impl Read,
    limit: usize,
    mut consume: impl FnMut(&[u8]),
    too_large: &str,
) -> Result<()> {
    let mut chunk = Secret([0u8; 8192]);
    let mut remaining = limit;
    loop {
        match pipe.read(&mut chunk.0) {
            Ok(0) => return Ok(()),
            Ok(n) if n <= remaining => {
                consume(&chunk.0[..n]);
                remaining -= n;
            }
            Ok(_) => return Err(error(too_large)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(error("could not read external provider pipe")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_and_argv_are_literal_and_never_shell_text() {
        for path in ["program with spaces", " a program ", "/bin/tool -flag"] {
            assert_eq!(environment_argv(SEAL_ENV, path.into()).unwrap(), [path]);
        }
        assert_eq!(
            environment_argv(
                OPEN_ENV,
                r#"  ["prog","--flag","a b","$literal",""] "#.into()
            )
            .unwrap(),
            ["prog", "--flag", "a b", "$literal", ""]
        );
        for text in ["[bad", "[1]", r#"["prog"] trailing"#] {
            assert!(environment_argv(SEAL_ENV, text.into()).is_err());
        }
    }

    #[test]
    fn unix_launch_accepts_native_images_and_direct_non_shell_shebangs_only() {
        for h in [
            &b"\x7fELF"[..],
            b"\xcf\xfa\xed\xfe",
            b"#!/usr/bin/env python3\n",
            b"#!/usr/bin/python3 -I\n",
        ] {
            assert!(unix_image(h));
        }
        for h in [
            &b"plain executable text"[..],
            b"#!/bin/sh\n",
            b"#!/usr/bin/env bash\n",
            b"#!/usr/bin/env -S sh\n",
            b"#!",
        ] {
            assert!(!unix_image(h));
        }
    }
}
