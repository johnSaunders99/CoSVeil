//! Single process boundary for the UI. No command lines, raw stderr, or environment dumps.
mod pipes;
use crate::{files::RepositoryDir, models::*, native_tool};
use std::{
    env,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        mpsc::{self, Receiver},
        Arc,
    },
    thread,
};
use zeroize::{Zeroize, Zeroizing};

pub const INPUT_LIMIT: usize = 16 * 1024 * 1024;
pub const SESSION_CHANGED: &str = "Repository identity changed or could not be verified. Session credentials were cleared. Refresh and re-enter them for this checkout.";
const KEYS: [&str; 3] = [
    "COSVEIL_PASSPHRASE",
    "COSVEIL_VAULT_OPEN_CMD",
    "COSVEIL_VAULT_SEAL_CMD",
];

#[derive(Clone, Default)]
pub struct Credentials {
    pub pass: Zeroizing<String>,
    pub open: Zeroizing<String>,
    pub seal: Zeroizing<String>,
    directory: Option<Arc<RepositoryDir>>,
}
impl Credentials {
    pub fn clear(&mut self) {
        self.pass.zeroize();
        self.open.zeroize();
        self.seal.zeroize();
        self.directory = None;
    }
    /// Pin before editing credentials, never silently rebind an existing session.
    pub fn bind(&mut self, repo: &Path) -> Result<(), &'static str> {
        if self.directory.is_some() {
            if self.same_directory(repo) {
                return Ok(());
            }
            self.clear();
            return Err(SESSION_CHANGED);
        }
        match RepositoryDir::open(repo) {
            Ok(d) => {
                self.directory = Some(Arc::new(d));
                Ok(())
            }
            Err(_) => {
                self.clear();
                Err(SESSION_CHANGED)
            }
        }
    }
    fn same_directory(&self, repo: &Path) -> bool {
        self.directory
            .as_ref()
            .is_some_and(|dir| dir.matches(repo).unwrap_or(false))
    }
    pub fn verify(&self, repo: &Path) -> Result<(), &'static str> {
        if !self.supplied() || self.same_directory(repo) {
            Ok(())
        } else {
            Err(SESSION_CHANGED)
        }
    }
    pub fn supplied(&self) -> bool {
        !self.pass.is_empty() || !self.open.is_empty() || !self.seal.is_empty()
    }
    fn configure(&self, cmd: &mut Command) {
        // In particular, clearing a field must not resurrect an inherited credential.
        for (key, value) in KEYS.iter().zip([&self.pass, &self.open, &self.seal]) {
            if value.is_empty() {
                cmd.env_remove(key);
            } else {
                cmd.env(key, value.as_str());
            }
        }
    }
}

pub use crate::commands::{AuditOptions, Request, WriteMode};

#[derive(Clone)]
pub struct Runner {
    exe: PathBuf,
}
pub type Outcome = Result<Reply, String>;
impl Runner {
    pub fn locate(explicit: Option<&Path>) -> Result<Self, String> {
        let current = env::current_exe()
            .and_then(|p| p.canonicalize())
            .map_err(|_| "Could not locate the running companion.")?;
        let exe = native_tool::companion(explicit, &current, "cosveil").map_err(|e| format!(
            "Cannot select the CoSVeil CLI: {e}. Install cosveil alongside cosveil-gui, or start with --cli EXEC."))?;
        Ok(Self { exe })
    }
    pub fn start(
        &self,
        repo: PathBuf,
        request: Request,
        credentials: Credentials,
        repaint: impl FnOnce() + Send + 'static,
    ) -> Receiver<Outcome> {
        let (tx, rx) = mpsc::channel();
        let runner = self.clone();
        thread::spawn(move || {
            let result = runner.run(&repo, &request, &credentials);
            let _ = tx.send(result);
            repaint();
        });
        rx
    }
    fn run(&self, repo: &Path, request: &Request, credentials: &Credentials) -> Outcome {
        let repo = std::path::absolute(repo).map_err(|_| "Cannot resolve repository directory.")?;
        if request.input().len() > INPUT_LIMIT {
            return Err(
                "Prompt and patch inputs are limited to 16 MiB. Split the input before continuing."
                    .into(),
            );
        }
        if let Request::Changes {
            mode: WriteMode::Reviewed(reviewed),
            ..
        } = request
        {
            if reviewed.applied
                || reviewed.operations.is_empty()
                || !valid_digest(&reviewed.plan_digest)
            {
                return Err("Missing a usable review token. Preview again before applying.".into());
            }
        }
        if [&credentials.pass, &credentials.open, &credentials.seal]
            .iter()
            .any(|v| v.as_bytes().contains(&0))
        {
            return Err("Session credentials cannot contain NUL characters.".into());
        }
        let mut cmd = Command::new(&self.exe);
        cmd.args(request.argv(&repo))
            .current_dir(self.exe.parent().expect("absolute CLI"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        credentials.configure(&mut cmd);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        #[cfg(unix)]
        crate::direct_exec::install(&mut cmd)
            .map_err(|_| "Invalid CLI arguments or environment.")?;
        // Recheck on the worker immediately before spawning, not just when the
        // drawer is opened. An unbound or replaced checkout receives no secret.
        credentials.verify(&repo)?;
        let child = cmd
            .spawn()
            .map_err(|_| "Could not start the selected CLI executable.")?;
        drop(cmd);
        let limit = if matches!(request, Request::Prompt { .. }) {
            INPUT_LIMIT
        } else {
            pipes::STDOUT_LIMIT
        };
        Self::finish(request, pipes::capture(child, request.input(), limit))
    }
    fn finish(request: &Request, output: Result<pipes::Output, &'static str>) -> Outcome {
        output
            .map_err(str::to_owned)
            .and_then(|out| Self::receipt(request, out))
            .map_err(|e| post_launch_error(request, e))
    }

    fn receipt(request: &Request, mut out: pipes::Output) -> Outcome {
        let gate = matches!(request, Request::Audit { .. } | Request::Handoff { .. })
            && out.status.code() == Some(2);
        if !out.status.success() && !gate {
            let hint = failure_hint(&out.stderr);
            return Err(format!("{} failed. {hint}", request.summary()));
        }
        fn json<T: serde::de::DeserializeOwned>(v: &[u8]) -> Result<T, String> {
            serde_json::from_slice(v).map_err(|_| {
                "Unexpected CLI report. Use matching versions of both binaries.".into()
            })
        }
        Ok(match request {
            Request::Init => Reply::Init(json(&out.stdout)?),
            Request::Vault => Reply::Vault(json(&out.stdout)?),
            Request::Status => Reply::Status(json(&out.stdout)?),
            Request::Export { .. } => Reply::Export(json(&out.stdout)?),
            Request::Audit { .. } => {
                let r: Audit = json(&out.stdout)?;
                if r.passed == gate {
                    return Err("Inconsistent audit result.".into());
                }
                Reply::Audit(r)
            }
            Request::Handoff { .. } => {
                let r: Handoff = json(&out.stdout)?;
                if r.published == gate || r.report.passed != r.published {
                    return Err("Inconsistent handoff result.".into());
                }
                Reply::Handoff(r)
            }
            Request::Prompt { .. } => Reply::Text(
                String::from_utf8(std::mem::take(&mut *out.stdout))
                    .map_err(|_| "Expected UTF-8 prompt output.")?,
            ),
            Request::Changes { mode, .. } => {
                let p: Plan = json(&out.stdout)?;
                let consistent = valid_digest(&p.plan_digest)
                    && match mode {
                        WriteMode::Preview => !p.applied,
                        WriteMode::Reviewed(reviewed) => {
                            p.applied && p.plan_digest == reviewed.plan_digest
                        }
                    };
                if !consistent {
                    return Err("Inconsistent CLI plan receipt.".into());
                }
                Reply::Changes(p)
            }
        })
    }
}

fn valid_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn post_launch_error(request: &Request, mut message: String) -> String {
    if request.writes() {
        message.push_str(
            " A write may have started. Inspect the workspace and destination before retrying.",
        );
    }
    message
}
// CLI/provider-controlled diagnostics can contain private paths or bytes. Classify; never echo.
fn conflict_hint(reasons: &[&str]) -> &'static str {
    let any = |pred: fn(&str) -> bool| reasons.iter().copied().any(pred);
    // Match only fixed CLI reason templates (prefixes/suffixes), never filenames
    // embedded inside single quotes such as `cannot create 'skeleton.md': ...`.
    if any(|r| r.starts_with("read-only skeleton ") || r.starts_with("legacy skeleton ")) {
        "This is a read-only skeleton. Re-export the original file as an explicit --only target before editing it."
    } else if any(|r| r.starts_with("legacy slice ")) {
        "This older slice lacks the inventory needed for this change. Export a fresh slice before continuing."
    } else if any(|r| {
        r == "destination overlaps an original path reserved at slice export"
            || r == "source was not in the exported slice"
    }) {
        "This change is outside the exported slice. Choose an unused shadow path, or export the intended original as an explicit --only target."
    } else if any(|r| {
        r.starts_with("New or renamed slice file collides with an existing original entry")
    }) {
        "Rename the file in the shadow. A slice cannot overwrite an existing original entry, even with force."
    } else if any(|r| {
        r == "cannot write through a hard link from a slice; separate the original files first"
    }) {
        "A hard link shares this file with another entry. Use a separate, single-link file for this change."
    } else if any(|r| {
        r == "unsafe or ambiguous slice destination"
            || (r.starts_with("slice write crosses aliased directory entries ")
                && r.ends_with(" (same device and inode)"))
    }) {
        "A path safety check refused this operation. Use regular local files and directories without links or aliases."
    } else if any(|r| r.starts_with("ingest:")) {
        "Check the unified diff paths, hunk counts and context against the current shadow."
    } else if any(|r| {
        r.ends_with(": file already exists in original repository")
            || r.ends_with(": destination already exists")
            || r.ends_with(
                ": occupied destination is not a single-link regular file; --force cannot replace it",
            )
    }) {
        "The destination is occupied or protected. Choose an unused destination rather than overwriting it."
    } else {
        "Compare the shadow edit with the current original. Resolve the difference before previewing again."
    }
}

fn failure_hint(bytes: &[u8]) -> &'static str {
    let text = String::from_utf8_lossy(bytes);
    let reasons: Vec<&str> = text
        .lines()
        .filter_map(|line| {
            line.trim_start()
                .strip_prefix("conflict: ")?
                .rsplit_once(" — ")
                .map(|(_, reason)| reason)
        })
        .collect();
    if !reasons.is_empty() {
        return conflict_hint(&reasons);
    }
    if [
        "passphrase",
        "authentication",
        "external vault",
        "vault provider",
        "COSVEIL_VAULT",
    ]
    .iter()
    .any(|s| text.contains(s))
    {
        "Check the in-memory session credentials and trusted provider."
    } else if text.contains("reviewed plan changed") {
        "The reviewed plan changed. Preview again before applying."
    } else if text.contains("hunk") || text.contains("ingest:") {
        "Check the unified diff paths, hunk counts and context against the current shadow."
    } else if text.contains("linked restore path")
        || text.contains("symlink")
        || text.contains("reparse")
        || text.contains("unsafe")
    {
        "A path safety check refused this operation. Use regular local files and directories without links or aliases."
    } else if text.contains("force") || text.contains("exists") {
        "The destination is occupied or protected. Choose an unused destination rather than overwriting it."
    } else if text.contains("conflict") || text.contains("drift") {
        "Compare the shadow edit with the current original. Resolve the difference before previewing again."
    } else {
        "Check the repository, selected paths and permissions. For private diagnostics, run the CLI locally."
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restore_conflict_details_get_specific_hints_without_private_paths() {
        for (reason, expected) in [
            ("read-only skeleton content, path or permissions differ from its baseline", "read-only skeleton"),
            ("destination overlaps an original path reserved at slice export", "outside the exported slice"),
            ("source was not in the exported slice", "outside the exported slice"),
            ("legacy slice has no omitted-path inventory", "Export a fresh slice"),
            ("cannot write through a hard link from a slice; separate the original files first", "single-link file"),
            ("unsafe or ambiguous slice destination", "without links or aliases"),
            ("slice write crosses aliased directory entries 'authentication' and 'passphrase' (same device and inode)", "without links or aliases"),
            ("ingest: hunk context mismatch", "unified diff"),
            ("cannot create 'skeleton.md': file already exists in original repository", "unused destination"),
            ("cannot create 'passphrase.txt': occupied destination is not a single-link regular file; --force cannot replace it", "unused destination"),
            ("New or renamed slice file collides with an existing original entry; --force cannot overwrite it. Rename the file in the shadow.", "Rename the file in the shadow"),
            ("original file 'authentication/skeleton.txt' was modified locally since export", "Resolve the difference"),
        ] {
            let stderr = format!("error: Restore conflict detected in 1 file(s); aborting without modifying original repo\n  conflict: private/skeleton/passphrase.txt (shadow: masked/hunk.txt) — {reason}\n");
            let hint = failure_hint(stderr.as_bytes());
            assert!(hint.contains(expected), "{reason}: {hint}");
            assert!(!hint.contains("private/") && !hint.contains("masked/") && !hint.contains(".txt") && !hint.contains(".md"));
        }
        // Changing only an embedded filename must never change the hint.
        let a = failure_hint(b"error: conflict\n  conflict: a (shadow: b) \xe2\x80\x94 cannot create 'normal.rs': file already exists in original repository\n");
        let b = failure_hint(b"error: conflict\n  conflict: a (shadow: b) \xe2\x80\x94 cannot create 'skeleton/passphrase/hard link.rs': file already exists in original repository\n");
        assert_eq!(a, b);
    }
    #[test]
    fn no_private_data_in_argv_or_diagnostics() {
        use std::ffi::OsStr;
        let secret = "private α / argument";
        let mut c = Credentials::default();
        c.pass.push_str(secret);
        c.open.push_str("hidden provider");
        let req = Request::Prompt {
            mask: false,
            level: None,
            update_vault: true,
            text: secret.into(),
        };
        let args = req.argv(Path::new("repo"));
        assert!(!args.iter().any(|a| a == secret || a == "--update-vault"));
        assert!(!req.summary().contains(secret));
        assert!(!failure_hint(format!("passphrase: {secret}").as_bytes()).contains(secret));
        let mut cmd = Command::new("unused");
        c.configure(&mut cmd);
        assert_eq!(
            cmd.get_envs()
                .find(|(k, _)| *k == OsStr::new(KEYS[0]))
                .unwrap()
                .1,
            Some(OsStr::new(secret))
        );
        c.clear();
        assert!(!c.supplied());
        c.configure(&mut cmd);
        assert!(cmd.get_envs().all(|(_, v)| v.is_none()));
    }
    #[test]
    fn args_use_clis_slice_and_patch_contracts() {
        let mut req = Request::Export {
            out: "shadow dir".into(),
            level: "l2".into(),
            only: vec![],
            deps: "skeleton".into(),
            force: false,
        };
        assert!(!req
            .argv(Path::new("repo"))
            .iter()
            .any(|s| s.to_string_lossy().contains("--deps")));
        if let Request::Export { only, .. } = &mut req {
            only.push("-a b.txt".into());
        }
        assert!(req
            .argv(Path::new("repo"))
            .contains(&"--only=-a b.txt".into()));
        let req = Request::Changes {
            shadow: "shadow".into(),
            patch: Some("body".into()),
            mode: WriteMode::Preview,
            force: false,
        };
        let a = req.argv(Path::new("repo"));
        assert!(
            a.contains(&"--dry-run".into())
                && a.contains(&"--json".into())
                && a.contains(&"-".into())
        );
        assert!(!a.contains(&"body".into()));
        assert_eq!(req.input(), b"body");
    }
    #[test]
    fn unsafe_cli_overrides_are_not_resolved() {
        for s in ["./cosveil", "tools/cosveil", "./cmd.exe", "../bin/cosveil"] {
            assert!(Runner::locate(Some(Path::new(s))).is_err());
        }
    }
    #[test]
    fn oversized_stdin_is_refused_before_starting_even_an_unavailable_executable() {
        let runner = Runner {
            exe: PathBuf::from("absent-test-CLI"),
        };
        let req = Request::Prompt {
            mask: true,
            level: None,
            update_vault: true,
            text: "x".repeat(INPUT_LIMIT + 1),
        };
        let error = runner
            .run(Path::new("."), &req, &Credentials::default())
            .err()
            .unwrap();
        assert!(error.contains("16 MiB") && !error.contains("may have started"));
    }
    #[test]
    fn a_missing_write_receipt_is_not_reported_as_a_rollback() {
        for request in [
            Request::Init,
            Request::Export {
                out: "out".into(),
                level: "l1".into(),
                only: vec![],
                deps: "full".into(),
                force: false,
            },
            Request::Handoff {
                shadow: "s".into(),
                options: Default::default(),
                out: "o".into(),
                force: false,
            },
            Request::Prompt {
                mask: true,
                update_vault: true,
                level: None,
                text: "private".into(),
            },
            Request::Audit {
                shadow: "s".into(),
                options: Default::default(),
                html: Some("report".into()),
            },
        ] {
            let msg = Runner::finish(&request, Err("Missing output."))
                .err()
                .unwrap();
            assert!(msg.contains("write may have started") && !msg.contains("private"));
        }
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;
        let output = pipes::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: Zeroizing::new(b"private malformed report".to_vec()),
            stderr: Zeroizing::new(b"private diagnostic".to_vec()),
        };
        let msg = Runner::finish(&Request::Init, Ok(output)).err().unwrap();
        assert!(msg.contains("Unexpected CLI report") && msg.contains("write may have started"));
        assert!(!msg.contains("private"));
        assert!(
            !post_launch_error(&Request::Status, "Invalid receipt.".into())
                .contains("write may have started")
        );
    }
}
