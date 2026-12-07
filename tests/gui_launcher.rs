use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::RwLock,
};
use tempfile::TempDir;

// On Linux, concurrent `fs::copy` + `fork()`/`execve()` in a multi-threaded test
// binary can trigger `ETXTBSY` (errno 26) if a sibling thread forks while the
// copied executable's writable FD is still open before `execve` closes CLOEXEC FDs.
// Take the write lock while creating executable copies and the read lock while
// spawning processes so no forked child can inherit a writable executable FD.
static EXEC_SYNC: RwLock<()> = RwLock::new(());

fn name(s: &str) -> String {
    format!("{}{}", s, env::consts::EXE_SUFFIX)
}
fn copy_exec(src: &Path, dst: &Path) {
    let _write = EXEC_SYNC.write().unwrap_or_else(|e| e.into_inner());
    fs::copy(src, dst).unwrap();
}
fn copy_cli(root: &Path) -> PathBuf {
    let p = root.join(name("cosveil"));
    copy_exec(Path::new(env!("CARGO_BIN_EXE_cosveil")), &p);
    p
}
fn run_output(cmd: &mut Command) -> Output {
    for attempt in 0..20 {
        let _read = EXEC_SYNC.read().unwrap_or_else(|e| e.into_inner());
        match cmd.output() {
            Ok(out) => return out,
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && attempt + 1 < 20 => {
                drop(_read);
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => panic!("failed to run command (attempt {}): {}", attempt, e),
        }
    }
    unreachable!()
}
#[test]
fn absent_optional_binary_and_unsafe_explicit_paths() {
    let d = TempDir::new().unwrap();
    let cli = copy_cli(d.path());
    let output = |more: &[&str]| {
        let mut cmd = Command::new(&cli);
        cmd.current_dir(d.path())
            .env("PATH", ".")
            .arg("gui")
            .args(more);
        run_output(&mut cmd)
    };
    let o = output(&[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("optional companion binary"));
    let o = output(&["--bin", "./cosveil"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("absolute path or a bare"));
    let shell = d.path().join(name("bash"));
    copy_exec(&cli, &shell);
    let o = output(&["--bin", shell.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("shell"));
}
#[test]
fn companion_selection_forwards_repo_and_current_cli_literally() {
    let d = TempDir::new().unwrap();
    let cli = copy_cli(d.path());
    let repo = d.path().join("repo & literal (test)");
    fs::create_dir(&repo).unwrap();
    let bin = d.path().join("trusted path");
    fs::create_dir(&bin).unwrap();
    let shim = bin.join(name("cosveil-gui"));
    {
        let _read = EXEC_SYNC.read().unwrap_or_else(|e| e.into_inner());
        assert!(
            Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/gui_recorder.rs"))
                .arg("-o")
                .arg(&shim)
                .status()
                .unwrap()
                .success()
        );
    }
    let sibling = d.path().join(name("cosveil-gui"));
    for how in ["explicit", "path", "sibling"] {
        let mut c = Command::new(&cli);
        c.env("COSVEIL_PASSPHRASE", "must not inherit")
            .env("COSVEIL_VAULT_OPEN_CMD", "private open")
            .env("COSVEIL_VAULT_SEAL_CMD", "private seal");
        c.current_dir(d.path())
            .arg("gui")
            .arg("ignored")
            .arg("--repo")
            .arg(repo.file_name().unwrap());
        if how == "explicit" {
            c.arg("--bin").arg(&shim);
        }
        if how == "sibling" {
            copy_exec(&shim, &sibling);
            c.env("PATH", ".");
        } else {
            c.env(
                "PATH",
                env::join_paths([Path::new("."), bin.as_path()]).unwrap(),
            );
        }
        let o = run_output(&mut c);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let receipt = fs::read_to_string(repo.join("receipt")).unwrap();
        let mut args = receipt.lines();
        assert_eq!(
            Path::new(args.next().unwrap()).canonicalize().unwrap(),
            repo.canonicalize().unwrap()
        );
        assert_eq!(Path::new(args.next().unwrap()), cli.canonicalize().unwrap());
        fs::remove_file(repo.join("receipt")).unwrap();
    }
}
