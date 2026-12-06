#![allow(dead_code)]

pub mod fixtures;

use cosveil::config::{shadow_state_path, ShadowStateStore};
use cosveil::types::{normalize_rel_path, sha256_hex};
use cosveil::vault::Vault;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

/// Captured result of invoking the `cosveil` CLI binary.
#[derive(Debug, Clone)]
pub struct CliOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CliOutput {
    pub fn combined(&self) -> String {
        format!("STDOUT:\n{}\nSTDERR:\n{}", self.stdout, self.stderr)
    }

    pub fn assert_success(&self, context: &str) {
        assert_eq!(
            self.code,
            0,
            "cosveil failed ({}) with exit code {}.\n{}",
            context,
            self.code,
            self.combined()
        );
    }
}

/// Run the compiled `cosveil` binary with the given arguments and optional working directory.
pub fn run_cosveil(args: &[&str], cwd: Option<&Path>) -> CliOutput {
    run_cosveil_with_env(args, cwd, &[])
}

/// Run the compiled `cosveil` binary with extra environment variables.
pub fn run_cosveil_with_env(args: &[&str], cwd: Option<&Path>, envs: &[(&str, &str)]) -> CliOutput {
    let bin = env!("CARGO_BIN_EXE_cosveil");
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .expect("failed to spawn cosveil binary for test");
    CliOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Run a `git` command inside `repo`, asserting exit status 0 and returning trimmed stdout.
pub fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("failed to execute git command");
    assert!(
        out.status.success(),
        "git {:?} failed in '{}'\nstdout: {}\nstderr: {}",
        args,
        repo.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Write raw bytes to a relative path under `root`, creating parent directories automatically.
pub fn write_rel(root: &Path, rel: &str, bytes: &[u8]) {
    write_bytes(root, rel, bytes);
}

/// Join a POSIX-style relative path onto `root` safely on both Windows and Unix.
pub fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut pb = root.to_path_buf();
    for part in rel.split('/') {
        if !part.is_empty() && part != "." {
            pb.push(part);
        }
    }
    pb
}

/// Write UTF-8 text to a POSIX-style relative path under `root`.
pub fn write_text(root: &Path, rel: &str, content: &str) {
    let full = join_rel(root, rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("failed to create parent directory");
    }
    fs::write(&full, content.as_bytes()).expect("failed to write text file");
}

/// Write arbitrary raw bytes to a POSIX-style relative path under `root`.
pub fn write_bytes(root: &Path, rel: &str, content: &[u8]) {
    let full = join_rel(root, rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("failed to create parent directory");
    }
    fs::write(&full, content).expect("failed to write binary file");
}

/// Read UTF-8 text from a POSIX-style relative path under `root`.
pub fn read_text(root: &Path, rel: &str) -> String {
    let full = join_rel(root, rel);
    fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read '{}': {}", full.display(), e))
}

/// Read raw bytes from a POSIX-style relative path under `root`.
pub fn read_bytes(root: &Path, rel: &str) -> Vec<u8> {
    let full = join_rel(root, rel);
    fs::read(&full).unwrap_or_else(|e| panic!("failed to read bytes '{}': {}", full.display(), e))
}

/// Initialize a fresh git repository with local user config and an initial commit.
pub fn init_git_repo(dir: &Path, commit_msg: &str) {
    run_git(dir, &["init", "--template="]);
    // This is a fresh fixture. Keep the platform config written by Git, then
    // append the same fixed identity and byte-preserving checkout policy once
    // instead of starting three more Git processes for every source repo.
    fs::OpenOptions::new()
        .append(true)
        .open(dir.join(".git/config"))
        .and_then(|mut config| config.write_all(
            b"\n[user]\n\tname = Enterprise Dev\n\temail = dev@acme-corp.com\n[core]\n\tautocrlf = false\n",
        ))
        .expect("configure fresh fixture repository");
    run_git(dir, &["add", "-A"]);
    run_git(dir, &["commit", "-m", commit_msg]);
}

/// Stage all changes and commit in `dir`.
pub fn git_commit_all(dir: &Path, commit_msg: &str) {
    run_git(dir, &["add", "-A"]);
    run_git(dir, &["commit", "-m", commit_msg]);
}

pub fn git_head(dir: &Path) -> String {
    run_git(dir, &["rev-parse", "HEAD"])
}

pub fn git_log_hashes(dir: &Path) -> Vec<String> {
    let out = run_git(dir, &["log", "--format=%H"]);
    out.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
        .collect()
}

pub fn git_commit_messages(dir: &Path) -> Vec<String> {
    let out = run_git(dir, &["log", "--format=%s"]);
    out.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
        .collect()
}

pub fn git_status_porcelain(dir: &Path) -> String {
    run_git(dir, &["status", "--porcelain"])
}

/// Snapshot all files under `root`, optionally skipping `.git/` and/or `.cosveil/`.
pub fn snapshot_tree(root: &Path, skip_git: bool, skip_cosveil: bool) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    // Prune only the two top-level directories the caller expressly excluded.
    // Full safety snapshots still traverse and read every file under both.
    for entry in WalkDir::new(root).into_iter().filter_entry(|e| {
        e.depth() != 1
            || !((skip_git && e.file_name() == ".git")
                || (skip_cosveil && e.file_name() == ".cosveil"))
    }) {
        let entry = entry.expect("failed to walk fixture during snapshot");
        let path = entry.path();
        if path == root || !path.is_file() {
            continue;
        }
        let rel = match path.strip_prefix(root) {
            Ok(r) => normalize_rel_path(r),
            Err(_) => continue,
        };
        if skip_git && (rel == ".git" || rel.starts_with(".git/")) {
            continue;
        }
        if skip_cosveil && (rel == ".cosveil" || rel.starts_with(".cosveil/")) {
            continue;
        }
        let bytes = fs::read(path).expect("failed to read file during snapshot");
        map.insert(rel, bytes);
    }
    map
}

/// Snapshot SHA-256 digests of all files under `root` (skipping `.git/` and `.cosveil/`).
pub fn snapshot_hashes(root: &Path) -> BTreeMap<String, String> {
    snapshot_tree(root, true, true)
        .into_iter()
        .map(|(k, v)| (k, sha256_hex(&v)))
        .collect()
}

/// Load the vault from an initialized repository and verify its bijectivity integrity.
pub fn load_vault(repo_root: &Path) -> Vault {
    let vault = Vault::load(repo_root)
        .unwrap_or_else(|e| panic!("failed to load vault in '{}': {}", repo_root.display(), e));
    vault
        .verify_integrity()
        .expect("vault failed bijectivity integrity check");
    vault
}

/// Load `.cosveil/shadow-state.json` from an initialized repository.
pub fn load_shadow_state(repo_root: &Path) -> ShadowStateStore {
    let path = shadow_state_path(repo_root);
    assert!(
        path.is_file(),
        "expected shadow-state.json at '{}'",
        path.display()
    );
    ShadowStateStore::load(repo_root).expect("failed to load shadow-state.json")
}

/// Look up the fake lowercase stem assigned to `orig_lower`, panicking with helpful diagnostics if absent.
pub fn require_stem(vault: &Vault, orig_lower: &str) -> String {
    match vault.stems.get_forward(orig_lower) {
        Some(fake) => fake.to_string(),
        None => panic!(
            "expected stem '{}' to be mapped in vault; mapped stems: {:?}",
            orig_lower, vault.stems.forward
        ),
    }
}

/// Convert a lowercase ASCII word into PascalCase (`"velrik"` -> `"Velrik"`).
pub fn pascal(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = String::with_capacity(s.len());
            out.push(first.to_ascii_uppercase());
            for c in chars {
                out.push(c.to_ascii_lowercase());
            }
            out
        }
    }
}

/// Assert strict bijectivity on every mapping namespace in `vault`.
pub fn assert_vault_strictly_bijective(vault: &Vault) {
    vault
        .verify_integrity()
        .expect("vault verify_integrity failed");
    for (name, map) in [
        ("l1_tokens", &vault.l1_tokens),
        ("stems", &vault.stems),
        ("l3_symbols", &vault.l3_symbols),
        ("paths", &vault.paths),
        ("packages", &vault.packages),
    ] {
        assert_eq!(
            map.forward.len(),
            map.reverse.len(),
            "namespace '{}' forward/reverse length mismatch",
            name
        );
        for (orig, fake) in &map.forward {
            assert_eq!(
                map.reverse.get(fake).map(|s| s.as_str()),
                Some(orig.as_str()),
                "namespace '{}' inverse mismatch for '{}' -> '{}'",
                name,
                orig,
                fake
            );
        }
    }
}

/// Find the shadow relative path corresponding to `orig_rel` using `shadow-state.json`.
pub fn shadow_path_for(repo_root: &Path, shadow_dir: &Path, orig_rel: &str) -> String {
    let store = load_shadow_state(repo_root);
    let state = store
        .find_for_shadow(shadow_dir)
        .unwrap_or_else(|| panic!("no shadow state found for '{}'", shadow_dir.display()));
    state
        .files_by_original
        .get(orig_rel)
        .map(|rec| rec.shadow_path.clone())
        .unwrap_or_else(|| {
            panic!(
                "original file '{}' not recorded in shadow-state.json; recorded keys: {:?}",
                orig_rel,
                state.files_by_original.keys().collect::<Vec<_>>()
            )
        })
}
