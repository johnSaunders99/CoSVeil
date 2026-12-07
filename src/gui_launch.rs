//! CLI-to-companion boundary. Only the repository and this CLI's identity cross in argv.
use crate::types::{CosveilError, Result};
use std::{env, io, path::Path, process::Command};

pub(crate) fn launch(repo: &Path, explicit: Option<&Path>) -> Result<()> {
    let cli = env::current_exe()?.canonicalize()?;
    let gui = crate::native_tool::companion(explicit, &cli, "cosveil-gui").map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            CosveilError::Other("cosveil-gui was not found. It is distributed as an optional companion binary: put it alongside cosveil, add its directory to PATH, or select it with --bin.".into())
        } else {
            CosveilError::Other(format!("invalid GUI executable: {}", e))
        }
    })?;
    let mut child = Command::new(&gui);
    // Resolve relative user input against the invoking directory, not the binary directory.
    // Don't canonicalize repository links away: the core must see and check the selected path.
    child
        .env_remove(crate::vault::DEFAULT_ENV)
        .env_remove(crate::vault::OPEN_ENV)
        .env_remove(crate::vault::SEAL_ENV)
        .current_dir(gui.parent().expect("absolute executable"))
        .arg("--repo")
        .arg(env::current_dir()?.join(repo))
        .arg("--cli")
        .arg(cli);
    #[cfg(unix)]
    crate::direct_exec::install(&mut child)?;
    let status = child.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(CosveilError::Other(format!(
            "cosveil-gui exited with {}",
            status
        )))
    }
}
