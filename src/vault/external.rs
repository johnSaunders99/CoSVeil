//! Trusted operator configuration only. The envelope supplies *only* stdin;
//! no repository metadata participates in program selection, argv or cwd.
use crate::native_tool::executable;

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
        let exe = executable(
            Path::new(&argv.0.remove(0)),
            &env::var_os("PATH").unwrap_or_default(),
            true,
        )
        .map_err(|e| error(&e.to_string()))?;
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
        command
            .env_remove(SEAL_ENV)
            .env_remove(OPEN_ENV)
            .env_remove(super::DEFAULT_ENV);
        #[cfg(unix)]
        crate::direct_exec::install(&mut command).map_err(|_| error("invalid provider command"))?;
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
}
