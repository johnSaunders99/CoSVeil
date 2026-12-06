mod common;
use common::{run_cosveil, run_git};
use std::{
    env, fs,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

#[test]
fn overlapping_init_cannot_adopt_a_temporary_gitignore_rule() {
    // Real init processes and a real Git index. Only the owner's final ignore
    // query is held; synchronization is on that event, never on a guessed delay.
    let temp = TempDir::new().unwrap();
    let tools = temp.path().join("tools");
    fs::create_dir(&tools).unwrap();
    let name = format!("git{}", env::consts::EXE_SUFFIX);
    let path = env::var_os("PATH").unwrap();
    let git = env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(&name))
        .find(|p| p.is_file())
        .expect("real Git on PATH");
    let build = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--crate-name", "init_guard_git"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/init_guard_git.rs"))
        .arg("-o")
        .arg(tools.join(&name))
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let shim_path = env::join_paths(std::iter::once(tools).chain(env::split_paths(&path))).unwrap();

    for (case, succeeds, overlap, preexisting) in [
        ("owner-succeeds", true, true, false),
        ("owner-rolls-back", false, true, false),
        ("lone-fresh-failure", false, false, false),
        ("lone-existing-failure", false, false, true),
    ] {
        let repo = temp.path().join(case);
        let gate = temp.path().join(format!("{}-gate", case));
        fs::create_dir(&repo).unwrap();
        fs::create_dir(&gate).unwrap();
        run_git(&repo, &["init", "-q"]);
        let ignore = repo.join(".gitignore");
        let meta = repo.join(".cosveil");
        let lock = meta.join("init.write-lock");
        let vault = meta.join("vault.json");
        let original = b"\xef\xbb\xbf*.tmp\r\n# keep exact bytes";
        if preexisting {
            fs::create_dir(&meta).unwrap(); // not owned by init
            fs::write(&ignore, original).unwrap();
        }
        let mut owner = Command::new(env!("CARGO_BIN_EXE_cosveil"));
        owner.current_dir(&repo).arg("init");
        if !succeeds {
            owner.arg("--force");
        }
        let mut owner = owner
            .env("PATH", &shim_path)
            .env("COSVEIL_TEST_REAL_GIT", &git)
            .env("COSVEIL_TEST_INIT_GATE", &gate)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !gate.join("ready").is_file() {
            if owner.try_wait().unwrap().is_some() || Instant::now() >= deadline {
                let _ = owner.kill();
                let out = owner.wait_with_output().unwrap();
                panic!(
                    "init did not reach the ignore check: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            thread::sleep(Duration::from_millis(10));
        }

        let held = lock.is_dir();
        let rule = fs::read(&ignore).unwrap();
        let contender = if overlap {
            Some(run_cosveil(
                if succeeds {
                    &["init", "--force"]
                } else {
                    &["init"]
                },
                Some(&repo),
            ))
        } else {
            None
        };
        let untouched = !vault.exists() && fs::read(&ignore).unwrap() == rule && lock.is_dir();
        fs::write(
            gate.join("release"),
            if succeeds { "allow" } else { "deny" },
        )
        .unwrap();
        let result = owner.wait_with_output().unwrap();
        assert!(
            held && untouched,
            "contender must not publish, edit the rule or release the owner's guard"
        );
        if let Some(other) = contender {
            assert_eq!(other.code, 1, "{}", other.combined());
            assert!(
                other.stderr.contains("init already in progress"),
                "{}",
                other.stderr
            );
        }
        assert!(!lock.exists());
        if succeeds {
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        } else {
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("Git does not ignore"));
            assert!(!vault.exists());
            if preexisting {
                assert_eq!(fs::read(&ignore).unwrap(), original);
                assert_eq!(fs::read_dir(&meta).unwrap().count(), 0);
            } else {
                assert!(!ignore.exists() && !meta.exists());
            }
            run_cosveil(&["init"], Some(&repo)).assert_success("retry after rollback");
        }
        assert!(vault.is_file());
        assert_eq!(
            run_git(&repo, &["check-ignore", ".cosveil/vault.json"]),
            ".cosveil/vault.json"
        );
    }
}

#[test]
fn busy_init_refuses_before_parsing_or_touching_private_files() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let lock = root.join(".cosveil/init.write-lock");
    let vault = root.join(".cosveil/vault.json");
    let ignore = root.join(".gitignore");
    fs::create_dir_all(&lock).unwrap();
    fs::write(&vault, b"not a vault").unwrap();
    fs::write(&ignore, [0xff]).unwrap();
    for args in [&["init"][..], &["init", "--force"]] {
        let out = run_cosveil(args, Some(root));
        assert_eq!(out.code, 1);
        assert!(
            out.stderr.contains("init already in progress"),
            "{}",
            out.stderr
        );
        assert!(lock.is_dir());
        assert_eq!(fs::read(&vault).unwrap(), b"not a vault");
        assert_eq!(fs::read(&ignore).unwrap(), [0xff]);
    }
}
