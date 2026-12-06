//! `cosveil init [path]` implementation: scan repository, detect L1 secrets/infra,
//! run unknown-vocabulary discovery, establish effective `.gitignore` protection,
//! create/update `.cosveil/config.toml` & `.cosveil/vault.json`, and reject unsafe
//! symlinks or already-tracked `.cosveil/` metadata.
//!
//! Owned by the `audit-cli` worker.

use crate::config::{
    self, config_path, shadow_state_path, vault_path, Config, ShadowStateStore, COSVEIL_DIR,
};
use crate::l1;
use crate::lang::wordlists;
use crate::mapper;
use crate::types::{
    decode_text_utf8_or_utf16, normalize_fs_key, CosveilError, InitReport, LanguageKind, Result,
};
use crate::vault::Vault;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static ISO_GIT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Options for `cosveil init`.
#[derive(Debug, Clone)]
pub struct InitOptions {
    pub repo_root: PathBuf,
}

/// Isolated Git execution environment compatible with Git 2.30.0+ on Windows/macOS/Linux.
///
/// Uses empty temporary `HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`, `template`, and `hooks`
/// directories plus `GIT_CONFIG_NOSYSTEM=1` and explicit `-c` overrides so host git configs,
/// templates, hooks, clean/smudge filters, and external diff drivers can never execute.
pub(crate) struct IsolatedGitEnv {
    root: PathBuf,
    pub(crate) home_dir: PathBuf,
    pub(crate) template_dir: PathBuf,
    pub(crate) hooks_dir: PathBuf,
}

impl IsolatedGitEnv {
    pub(crate) fn new() -> Result<Self> {
        let seq = ISO_GIT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "cosveil-git-iso-{}-{}-{}",
            std::process::id(),
            seq,
            nanos
        ));
        let home_dir = root.join("home");
        let template_dir = root.join("template");
        let hooks_dir = root.join("hooks");

        fs::create_dir(&root).map_err(|e| CosveilError::io(&root, e))?;
        fs::create_dir_all(&home_dir).map_err(|e| CosveilError::io(&home_dir, e))?;
        fs::create_dir_all(&template_dir).map_err(|e| CosveilError::io(&template_dir, e))?;
        fs::create_dir_all(&hooks_dir).map_err(|e| CosveilError::io(&hooks_dir, e))?;

        Ok(IsolatedGitEnv {
            root,
            home_dir,
            template_dir,
            hooks_dir,
        })
    }

    /// Return the POSIX-normalized path of the empty template directory (for `git init --template=`).
    pub(crate) fn template_arg(&self) -> String {
        format!(
            "--template={}",
            self.template_dir.to_string_lossy().replace('\\', "/")
        )
    }

    /// Build a strictly isolated `git` [`Command`] running in `cwd`.
    pub(crate) fn command(&self, cwd: &Path) -> Command {
        let hooks_posix = self.hooks_dir.to_string_lossy().replace('\\', "/");
        let mut cmd = Command::new("git");
        // Do not inherit object databases, alternates, config injection, trace destinations,
        // protocol helpers, or other Git process controls from the invoking shell.
        for (key, _) in std::env::vars_os() {
            if key
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("GIT_")
            {
                cmd.env_remove(key);
            }
        }
        cmd.current_dir(cwd)
            .env_remove(crate::vault::DEFAULT_ENV)
            .env_remove(crate::vault::SEAL_ENV)
            .env_remove(crate::vault::OPEN_ENV)
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("HOME", &self.home_dir)
            .env("USERPROFILE", &self.home_dir)
            .env("XDG_CONFIG_HOME", &self.home_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TEMPLATE_DIR", &self.template_dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("HOMEDRIVE")
            .env_remove("HOMEPATH")
            .args([
                "-c",
                &format!("core.hooksPath={}", hooks_posix),
                "-c",
                "core.attributesfile=",
                "-c",
                "core.excludesfile=",
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.quotepath=false",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.pager=cat",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "filter.lfs.clean=",
                "-c",
                "filter.lfs.smudge=",
                "-c",
                "filter.lfs.process=",
                "-c",
                "filter.lfs.required=false",
                "-c",
                "diff.external=",
            ]);
        cmd
    }
}

/// Do not run repository commands through linked metadata or local executable filters.
pub(crate) fn validate_shadow_git(root: &Path, iso: &IsolatedGitEnv) -> Result<()> {
    let git = root.join(".git");
    if is_symlink_or_reparse(&git)? || !git.is_dir() {
        return Err(CosveilError::Git(
            "shadow .git is not a local directory".into(),
        ));
    }
    for e in walkdir::WalkDir::new(&git).follow_links(false) {
        let e = e.map_err(|_| CosveilError::Git("could not inspect shadow .git".into()))?;
        if is_symlink_or_reparse(e.path())? {
            return Err(CosveilError::Git(
                "shadow .git contains a link or reparse point".into(),
            ));
        }
    }
    for rel in [
        "commondir",
        "objects/info/alternates",
        "objects/info/http-alternates",
    ] {
        if git.join(rel).exists() {
            return Err(CosveilError::Git(
                "shadow .git refers to external Git storage".into(),
            ));
        }
    }
    // Parse this file directly, without discovering a parent repo or following includes.
    let out = iso
        .command(root)
        .args(["config", "--no-includes", "--name-only", "--file"])
        .arg(".git/config")
        .arg("--list")
        .output()
        .map_err(|e| CosveilError::io(&git, e))?;
    if !out.status.success()
        || String::from_utf8_lossy(&out.stdout).lines().any(|k| {
            let k = k.to_ascii_lowercase();
            k.starts_with("include.")
                || k.starts_with("includeif.")
                || k.starts_with("filter.")
                || k.starts_with("extensions.")
                || k == "core.worktree"
        })
    {
        return Err(CosveilError::Git(
            "unsupported or unreadable shadow Git configuration".into(),
        ));
    }
    Ok(())
}

impl Drop for IsolatedGitEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Detect whether `path` is a symlink or Windows NTFS reparse point (junction/mount point)
/// without following links. Returns `Ok(false)` if `path` does not exist.
pub(crate) fn is_symlink_or_reparse(path: &Path) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(CosveilError::io(path, e)),
    };
    Ok(metadata_is_symlink_or_reparse(&meta))
}

/// Inspect already-fetched `symlink_metadata` for symlink or Windows reparse-point attributes.
pub(crate) fn metadata_is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn verify_metadata_dir(dir: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CosveilError::io(dir, e)),
    };
    if metadata_is_symlink_or_reparse(&meta) {
        return Err(CosveilError::Config(format!(
            "refusing unsafe '.cosveil' metadata directory '{}': symlink or reparse point detected",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(CosveilError::Config(format!(
            "refusing unsafe '.cosveil' path '{}': exists and is not a regular directory",
            dir.display()
        )));
    }
    Ok(())
}

/// Verify `.cosveil/` and its metadata files are not symlinks/reparse points.
pub(crate) fn verify_cosveil_dir_not_symlinked(repo_root: &Path) -> Result<()> {
    let dir = config::cosveil_dir(repo_root);
    verify_metadata_dir(&dir)?;
    for file_path in [
        config_path(repo_root),
        vault_path(repo_root),
        shadow_state_path(repo_root),
    ] {
        if is_symlink_or_reparse(&file_path)? {
            return Err(CosveilError::Config(format!(
                "refusing unsafe metadata file '{}': symlink or reparse point detected",
                file_path.display()
            )));
        }
    }
    if dir.is_dir() {
        for entry_res in fs::read_dir(&dir).map_err(|e| CosveilError::io(&dir, e))? {
            let entry = entry_res.map_err(|e| CosveilError::io(&dir, e))?;
            let p = entry.path();
            if is_symlink_or_reparse(&p)? {
                return Err(CosveilError::Config(format!(
                    "refusing unsafe symlink or reparse point inside '.cosveil/': '{}'",
                    p.display()
                )));
            }
        }
    }
    Ok(())
}

/// Refuse initialization if any file under `.cosveil/` is already tracked in Git.
fn ensure_cosveil_not_git_tracked(repo_root: &Path) -> Result<()> {
    let iso = IsolatedGitEnv::new()?;
    if !inside_git_worktree(repo_root)? {
        return Ok(());
    }
    let output = iso
        .command(repo_root)
        .args(["ls-files", "--", COSVEIL_DIR])
        .output()
        .map_err(|e| CosveilError::io(repo_root, e))?;
    if !output.status.success() {
        return Err(CosveilError::Git(
            "could not verify the Git index before writing metadata".into(),
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let tracked: Vec<&str> = stdout
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if !tracked.is_empty() {
        return Err(CosveilError::Config(format!(
            "refusing to initialize: CoSVeil metadata is already tracked by Git ({}). Untrack it manually (e.g. `git rm --cached -r .cosveil`) before running `cosveil init`.",
            tracked.join(", ")
        )));
    }
    Ok(())
}

/// Initialize CoSVeil inside `opts.repo_root` (idempotent if already initialized).
pub fn run_init(opts: &InitOptions) -> Result<InitReport> {
    run_init_with_force(opts, false)
}

/// The ignore rule and the vault are one init transaction. Even an initializer
/// that would not edit an existing rule must not adopt another's uncommitted rule.
struct InitGuard {
    lock: PathBuf,
    created_parent: bool,
}

impl InitGuard {
    fn acquire(repo: &Path) -> Result<Self> {
        use std::io::ErrorKind;
        let dir = config::cosveil_dir(repo);
        let lock = dir.join("init.write-lock");
        let busy = || {
            CosveilError::Config(
                "init already in progress; retry later. After an interruption, remove the empty \
             .cosveil/init.write-lock directory only when no init is running"
                    .into(),
            )
        };

        // A busy caller need not even inspect the vault. Never follow a linked
        // metadata directory, and never steal an existing lock on timeout.
        verify_metadata_dir(&dir)?;
        match fs::symlink_metadata(&lock) {
            Ok(_) => return Err(busy()),
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(CosveilError::io(&lock, e)),
        }
        verify_cosveil_dir_not_symlinked(repo)?;
        let created_parent = match fs::create_dir(&dir) {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                verify_metadata_dir(&dir)?;
                false
            }
            Err(e) => return Err(CosveilError::io(&dir, e)),
        };
        // This mkdir, not either preflight check, decides who owns the lock.
        match fs::create_dir(&lock) {
            Ok(()) => Ok(Self {
                lock,
                created_parent,
            }),
            Err(e) => {
                if created_parent {
                    let _ = fs::remove_dir(&dir); // succeeds only if still empty
                }
                if e.kind() == ErrorKind::AlreadyExists {
                    Err(busy())
                } else {
                    Err(CosveilError::io(&lock, e))
                }
            }
        }
    }
}

impl Drop for InitGuard {
    fn drop(&mut self) {
        if fs::remove_dir(&self.lock).is_ok() && self.created_parent {
            // Never recursively remove metadata, a successor's lock, or a
            // directory which existed before this initialization.
            if let Some(dir) = self.lock.parent() {
                let _ = fs::remove_dir(dir);
            }
        }
    }
}

/// Initialize CoSVeil inside `opts.repo_root`.
///
/// Safety guarantees:
/// - Rejects symlinked / reparse-point `.cosveil/` dirs, metadata files, and `.gitignore`.
/// - Refuses initialization if any file under `.cosveil/` is already tracked in Git.
/// - Holds an exclusive init guard from before inspecting ignore rules through publication or rollback.
/// - Establishes effective `.gitignore` protection BEFORE creating or saving `.cosveil/vault.json`.
/// - When `force` is `false`, preserves existing config/vault/shadow-state; when `true`, resets them.
pub fn run_init_with_force(opts: &InitOptions, force: bool) -> Result<InitReport> {
    if !opts.repo_root.is_dir() {
        return Err(CosveilError::Config(format!(
            "repository path '{}' does not exist or is not a directory",
            opts.repo_root.display()
        )));
    }

    // Keep this binding alive across all early returns and with_gitignore_entry's rollback.
    let _init_guard = InitGuard::acquire(&opts.repo_root)?;
    let gitignore_path = opts.repo_root.join(".gitignore");
    if is_symlink_or_reparse(&gitignore_path)? {
        return Err(CosveilError::Config(format!(
            "refusing unsafe '.gitignore' at '{}': symlink or reparse point detected",
            gitignore_path.display()
        )));
    }

    // 2. Refuse if any file under `.cosveil/` is already tracked in Git (leaves zero newly written vault).
    ensure_cosveil_not_git_tracked(&opts.repo_root)?;

    let cfg_path = config_path(&opts.repo_root);
    let v_path = vault_path(&opts.repo_root);
    let state_path = shadow_state_path(&opts.repo_root);

    let config_existed = cfg_path.is_file();
    let config = if !force && config_existed {
        Config::load_from_path(&cfg_path)?
    } else {
        Config::default()
    };

    let reserved = wordlists::reserved_words_set(&config.protected_words);
    config.validate(&reserved)?;

    let vault_existed = v_path.is_file();
    let mut vault = if vault_existed {
        if force {
            Vault::reset_existing(&opts.repo_root)?
        } else {
            Vault::load(&opts.repo_root)?
        }
    } else {
        Vault::new_fresh(&opts.repo_root)
    };
    vault.check_write_provider()?;

    // 3. Scan repository deterministically (fail-closed on unreadable/non-UTF-8 `.gitignore`).
    let walked_files = walk_repo_files(&opts.repo_root, &config, None)?;
    let mut files_scanned: usize = 0;
    let mut discovered_l1: BTreeSet<String> = BTreeSet::new();
    let mut text_files: Vec<(PathBuf, String)> = Vec::new();

    for wf in walked_files {
        let bytes = fs::read(&wf.abs_path).map_err(|e| CosveilError::io(&wf.abs_path, e))?;
        files_scanned += 1;

        if LanguageKind::from_path(&wf.rel_path) == LanguageKind::Binary {
            continue;
        }
        let content = match decode_text_utf8_or_utf16(&bytes) {
            Some(s) => s,
            None => continue,
        };

        vault.register_repo_tokens(extract_repo_tokens(&content));
        vault.register_repo_text_l1_guards(&content);

        text_files.push((wf.rel_path, content));
    }

    // Reserve literal placeholder spellings across the whole repository before the
    // first allocation. Discovery order must not turn a fresh init into a collision.
    for (path, content) in &text_files {
        for m in l1::detect_for_kind(content, &config, LanguageKind::from_path(path)) {
            discovered_l1.insert(m.raw.clone());
            vault.get_or_create_l1(m.category, &m.raw)?;
        }
    }

    let discovery = crate::discovery::discover(&text_files, &config);
    let effective = discovery.effective_config(&config);
    vault.dependency_words = discovery.dependencies.clone();
    vault.go_internal_prefixes = effective.internal_go_modules.clone();
    sync_pinned_glossary(&mut vault, &config, &reserved)?;
    mapper::discover_repo_vocabulary(&text_files, &effective, &mut vault)?;

    // 4. Establish effective `.gitignore` protection FIRST — before writing any secret vault to disk!
    //    If updating `.gitignore` fails, return immediately without creating `.cosveil/vault.json`.
    let gitignore_updated = with_gitignore_entry(&opts.repo_root, || {
        let metadata = vec![format!("{}/vault.json", COSVEIL_DIR)];
        if !IgnoreQuery::new(&opts.repo_root)?
            .ignored(&opts.repo_root, &metadata)?
            .contains(&metadata[0])
        {
            return Err(CosveilError::Config(
                "Git does not ignore .cosveil/vault.json; no vault written".into(),
            ));
        }
        verify_cosveil_dir_not_symlinked(&opts.repo_root)?;
        vault.save_and_publish(&opts.repo_root, vault_existed, || {
            publish_init_metadata(
                &opts.repo_root,
                &config,
                force || !config_existed,
                force || !state_path.is_file(),
            )
        })
    })?;

    Ok(InitReport {
        repo_root: opts.repo_root.clone(),
        files_scanned,
        l1_tokens_discovered: discovered_l1.len(),
        stems_mapped: vault.stems.len(),
        findings: discovery.findings,
        auto_protected_dependencies: discovery.dependencies,
        gitignore_updated,
        config_path: cfg_path,
        vault_path: v_path,
    })
}

/// State publication is atomic. If it fails after publishing the config,
/// restore that file too before the vault guard restores its old envelope.
fn publish_init_metadata(
    repo: &Path,
    cfg: &Config,
    write_config: bool,
    write_state: bool,
) -> Result<()> {
    let path = config_path(repo);
    let previous = if write_config && write_state {
        match fs::read(&path) {
            Ok(bytes) => Some(crate::crypto::Secret(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(CosveilError::io(&path, e)),
        }
    } else {
        None
    };
    if write_config {
        let data = toml::to_string_pretty(cfg)
            .map_err(|_| CosveilError::Config("could not serialize init config".into()))?;
        config::atomic_write(&path, data.as_bytes())?;
    }
    if write_state {
        if let Err(err) = ShadowStateStore::default().save(repo) {
            if write_config {
                let restored = match previous {
                    Some(old) => config::atomic_write(&path, &old.0),
                    None => fs::remove_file(&path).map_err(|e| CosveilError::io(&path, e)),
                };
                if let Err(recovery) = restored {
                    return Err(CosveilError::Config(format!(
                        "{}; config rollback failed: {}",
                        err, recovery
                    )));
                }
            }
            return Err(err);
        }
    }
    Ok(())
}

/// Reconcile user-pinned entries from `config.stem_glossary` into `vault`.
///
/// Assumes `config.validate(reserved)` has already passed. If a user pinned a stem in
/// `.cosveil/config.toml` that previously received a different *unpinned* auto-generated fake
/// during `cosveil init`, the unpinned entry is cleanly replaced before pinning.
pub(crate) fn sync_pinned_glossary(
    vault: &mut Vault,
    config: &Config,
    reserved: &BTreeSet<String>,
) -> Result<()> {
    if config.stem_glossary.is_empty() {
        return Ok(());
    }

    for (orig_raw, fake_raw) in &config.stem_glossary {
        let orig = orig_raw.trim().to_ascii_lowercase();
        let fake = fake_raw.trim().to_ascii_lowercase();
        let fake_plural = format!("{}s", fake);

        if let Some(existing) = vault.stem_entries.get(&orig).cloned() {
            if !existing.pinned && existing.fake != fake {
                remove_stem_entry(vault, &orig);
            }
        }

        let conflicting_unpinned: Vec<String> = vault
            .stem_entries
            .values()
            .filter(|e| {
                !e.pinned
                    && e.original != orig
                    && (e.fake == fake
                        || e.fake == fake_plural
                        || e.fake_plural == fake
                        || e.fake_plural == fake_plural)
            })
            .map(|e| e.original.clone())
            .collect();
        for other_orig in conflicting_unpinned {
            remove_stem_entry(vault, &other_orig);
        }
    }

    for (orig_raw, fake_raw) in &config.stem_glossary {
        let orig = orig_raw.trim().to_ascii_lowercase();
        let fake = fake_raw.trim().to_ascii_lowercase();
        vault.register_pinned_stem(&orig, &fake, None, reserved)?;
    }

    vault.verify_integrity()?;
    Ok(())
}

fn remove_stem_entry(vault: &mut Vault, orig: &str) {
    if let Some(entry) = vault.stem_entries.remove(orig) {
        vault.stems.forward.remove(&entry.original);
        vault.stems.reverse.remove(&entry.fake);
    }
}

/// Ensure `.cosveil/` is effectively ignored by `<repo_root>/.gitignore` without duplicating
/// already-effective entries, while defeating trailing negations such as `!.cosveil/vault.json`.
///
/// Returns `true` if `.gitignore` was created or modified. Fails closed if `.gitignore` is
/// a symlink, unreadable, or invalid UTF-8.
pub fn ensure_gitignore_entry(repo_root: &Path) -> Result<bool> {
    with_gitignore_entry(repo_root, || Ok(()))
}

fn gitignore_snapshot(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CosveilError::io(path, e)),
        Ok(m) if !m.is_file() || metadata_is_symlink_or_reparse(&m) => {
            Err(CosveilError::Config(format!(
                "refusing non-regular or symlinked '.gitignore' at '{}'",
                path.display()
            )))
        }
        Ok(_) => fs::read(path)
            .map(Some)
            .map_err(|e| CosveilError::io(path, e)),
    }
}

fn with_gitignore_entry(repo: &Path, publish: impl FnOnce() -> Result<()>) -> Result<bool> {
    let path = repo.join(".gitignore");
    let before = gitignore_snapshot(&path)?;
    let raw = std::str::from_utf8(before.as_deref().unwrap_or_default()).map_err(|e| {
        CosveilError::Config(format!(
            "failed to read '{}': invalid UTF-8 ({})",
            path.display(),
            e
        ))
    })?;

    // An explicit directory rule protects all present and future metadata. If a later
    // negation could undo it, append a final unconditional rule rather than guessing.
    let mut protected = false;
    let mut vault_negated = false;
    for line in raw
        .trim_start_matches('\u{FEFF}')
        .lines()
        .map(|l| l.trim_end())
    {
        if matches!(line, ".cosveil/" | "/.cosveil/" | ".cosveil" | "/.cosveil") {
            protected = true;
            vault_negated = false;
        } else if line.starts_with('!') {
            protected = false;
            vault_negated = true;
        }
    }
    if protected {
        publish()?;
        return Ok(false);
    }

    let newline = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let mut suffix = String::new();
    if !raw.is_empty() && !raw.ends_with('\n') {
        suffix.push_str(newline);
    }
    suffix.push_str(COSVEIL_DIR);
    suffix.push('/');
    suffix.push_str(newline);
    if vault_negated {
        // Defeat trailing file-level negations (e.g. `!.cosveil/vault.json`) explicitly too.
        suffix.push_str(COSVEIL_DIR);
        suffix.push_str("/*");
        suffix.push_str(newline);
    }

    // Append in place: retain the user's original bytes, file permissions and
    // links. Exclusive creation avoids truncating a newly appeared file.
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create_new(before.is_none())
        .open(&path)
        .map_err(|e| CosveilError::io(&path, e))?;
    let write = file
        .write_all(suffix.as_bytes())
        .map_err(|e| CosveilError::io(&path, e));
    drop(file);
    let partial = write.is_err();
    if let Err(err) = write.and_then(|_| publish()) {
        if let Err(recovery) =
            undo_gitignore_append(&path, before.as_deref(), suffix.as_bytes(), partial)
        {
            return Err(CosveilError::Config(format!(
                "{}; .gitignore rollback failed: {}",
                err, recovery
            )));
        }
        return Err(err);
    }
    Ok(true)
}

fn undo_gitignore_append(
    path: &Path,
    before: Option<&[u8]>,
    suffix: &[u8],
    partial: bool,
) -> Result<()> {
    let current = gitignore_snapshot(path)?;
    if current.as_deref() == before {
        return Ok(());
    }
    let original = before.unwrap_or_default();
    let ours = current
        .as_deref()
        .and_then(|bytes| bytes.strip_prefix(original))
        .map_or(false, |tail| {
            tail == suffix || (partial && suffix.starts_with(tail))
        });
    if !ours {
        return Err(CosveilError::Config(
            ".gitignore changed during init; refusing to discard intervening edits".into(),
        ));
    }
    match before {
        Some(_) => fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|f| f.set_len(original.len() as u64)),
        None => fs::remove_file(path),
    }
    .map_err(|e| CosveilError::io(path, e))
}

/// A deterministic walked file entry relative to a repository or shadow root.
#[derive(Debug, Clone)]
pub(crate) struct WalkedFile {
    pub abs_path: PathBuf,
    pub rel_path: PathBuf,
    pub rel_posix: String,
}

/// A broken index/repository is not the same thing as an unversioned source folder.
fn inside_git_worktree(root: &Path) -> Result<bool> {
    let abs = fs::canonicalize(root).map_err(|e| CosveilError::io(root, e))?;
    for dir in abs.ancestors() {
        let git = dir.join(".git");
        match fs::symlink_metadata(&git) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(CosveilError::io(git, e)),
        }
    }
    Ok(false)
}

/// Use Git's actual wildmatch/negation semantics (including core.ignorecase). Plain
/// folders use a temporary empty Git directory; never initialize the source for them.
struct IgnoreQuery {
    env: IsolatedGitEnv,
    temporary_git: Option<PathBuf>,
}

impl IgnoreQuery {
    fn new(root: &Path) -> Result<Self> {
        let env = IsolatedGitEnv::new()?;
        let temporary_git = if inside_git_worktree(root)? {
            None
        } else {
            let dir = env.root.join("ignore.git");
            let out = env
                .command(root)
                .args(["init", "--bare", &env.template_arg()])
                .arg(&dir)
                .output()
                .map_err(|e| CosveilError::io(root, e))?;
            if !out.status.success() {
                return Err(CosveilError::Git("cannot initialize ignore matcher".into()));
            }
            Some(dir)
        };
        Ok(Self { env, temporary_git })
    }

    fn ignored(&self, root: &Path, paths: &[String]) -> Result<BTreeSet<String>> {
        if paths.is_empty() {
            return Ok(BTreeSet::new());
        }
        let mut cmd = self.env.command(root);
        if let Some(ref dir) = self.temporary_git {
            cmd.arg("--git-dir").arg(dir).arg("--work-tree=.");
        }
        // Use a seekable input to avoid pipe deadlock for large path batches.
        let mut input = tempfile::tempfile().map_err(|e| CosveilError::io(root, e))?;
        for path in paths {
            input
                .write_all(b"./")
                .and_then(|_| input.write_all(path.as_bytes()))
                .and_then(|_| input.write_all(&[0]))
                .map_err(|e| CosveilError::io(root, e))?;
        }
        input
            .seek(SeekFrom::Start(0))
            .map_err(|e| CosveilError::io(root, e))?;
        let out = cmd
            .args(["check-ignore", "--no-index", "-z", "--stdin"])
            .stdin(input)
            .output()
            .map_err(|e| CosveilError::io(root, e))?;
        if !matches!(out.status.code(), Some(0) | Some(1)) || !out.stderr.is_empty() {
            return Err(CosveilError::Git(format!(
                "could not evaluate Git ignore rules: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(std::str::from_utf8(&out.stdout)
            .map_err(|_| CosveilError::Config("invalid UTF-8 path in Git ignore output".into()))?
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(|s| s.strip_prefix("./").unwrap_or(s).to_owned())
            .collect())
    }
}

fn validate_ignore_file(dir: &Path) -> Result<()> {
    let path = dir.join(".gitignore");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CosveilError::io(&path, e)),
        Ok(meta) if metadata_is_symlink_or_reparse(&meta) || !meta.is_file() => {
            return Err(CosveilError::Config(format!(
                "not a regular .gitignore file: {}",
                path.display()
            )));
        }
        _ => (),
    }
    let bytes = fs::read(&path).map_err(|e| CosveilError::io(&path, e))?;
    std::str::from_utf8(&bytes)
        .map_err(|_| CosveilError::Config(format!("invalid UTF-8 in {}", path.display())))?;
    Ok(())
}

/// Normalize a path (which may not exist yet on disk) into a comparable lowercase/POSIX key.
pub(crate) fn normalize_path_for_guard(path: &Path) -> String {
    if path.exists() {
        return normalize_fs_key(path);
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };

    let mut existing = abs.clone();
    let mut tail: Vec<String> = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_string_lossy().to_string());
                if !existing.pop() {
                    break;
                }
            }
            None => break,
        }
    }

    let mut resolved = if existing.exists() {
        fs::canonicalize(&existing).unwrap_or(existing)
    } else {
        lexical_normalize(&abs)
    };
    for seg in tail.into_iter().rev() {
        if seg == "." {
            continue;
        } else if seg == ".." {
            resolved.pop();
        } else {
            resolved.push(seg);
        }
    }

    let mut s = resolved.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = s.strip_prefix("//?/") {
        s = stripped.to_string();
    }
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Deterministically walk all non-ignored regular files in `repo_root`, sorted by POSIX relative path.
///
/// Unconditionally skips `.git/`, `.cosveil/`, and symlinks/reparse points (never following links
/// outside the repository), enforces `config.should_ignore(...)` plus root and nested `.gitignore`
/// rules (failing closed if any `.gitignore` is unreadable or invalid UTF-8), and skips an optional
/// excluded output directory if nested inside `repo_root`.
pub(crate) fn walk_repo_files(
    repo_root: &Path,
    config: &Config,
    extra_skip_dir: Option<&Path>,
) -> Result<Vec<WalkedFile>> {
    walk_repo_inventory(repo_root, config, extra_skip_dir, None)
}

/// For partial exports, remember the *name* of each exclusion without entering
/// an ignored or linked directory. Restore must not recreate that namespace.
pub(crate) fn walk_repo_inventory(
    repo_root: &Path,
    config: &Config,
    extra_skip_dir: Option<&Path>,
    mut excluded: Option<&mut BTreeSet<String>>,
) -> Result<Vec<WalkedFile>> {
    let git = IgnoreQuery::new(repo_root)?;
    let skip_key = extra_skip_dir.map(normalize_path_for_guard);
    let mut dirs = vec![repo_root.to_owned()];
    let mut files = Vec::new();
    while !dirs.is_empty() {
        let mut batch = Vec::new();
        for dir in dirs.drain(..) {
            validate_ignore_file(&dir)?;
            for item in fs::read_dir(&dir).map_err(|e| CosveilError::io(&dir, e))? {
                let path = item.map_err(|e| CosveilError::io(&dir, e))?.path();
                let rel = path.strip_prefix(repo_root).unwrap().to_owned();
                let meta = fs::symlink_metadata(&path).map_err(|e| CosveilError::io(&path, e))?;
                let internal_backup = meta.is_dir()
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map_or(false, |n| {
                            n.starts_with(".cosveil-staging-") || n.starts_with(".cosveil-backup-")
                        });
                if internal_backup
                    || metadata_is_symlink_or_reparse(&meta)
                    || config.should_ignore(&rel)
                    || skip_key
                        .as_ref()
                        .map_or(false, |key| normalize_path_for_guard(&path) == *key)
                    || (!meta.is_file() && !meta.is_dir())
                {
                    if let Some(names) = &mut excluded {
                        names.insert(crate::types::normalize_rel_path(&rel));
                    }
                    continue;
                }
                let posix = rel
                    .components()
                    .map(|c| c.as_os_str().to_str().filter(|s| !s.contains('\\')))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| {
                        CosveilError::Config("cannot represent source path losslessly".into())
                    })?
                    .join("/");
                batch.push((
                    WalkedFile {
                        abs_path: path,
                        rel_path: rel,
                        rel_posix: posix,
                    },
                    meta.is_dir(),
                ));
            }
        }
        let paths = batch
            .iter()
            .map(|(f, _)| f.rel_posix.clone())
            .collect::<Vec<_>>();
        let ignored = git.ignored(repo_root, &paths)?;
        for (f, dir) in batch {
            if ignored.contains(&f.rel_posix) {
                if let Some(names) = &mut excluded {
                    names.insert(f.rel_posix);
                }
                continue;
            }
            if dir {
                dirs.push(f.abs_path);
            } else {
                files.push(f);
            }
        }
    }
    files.sort_by(|a, b| a.rel_posix.cmp(&b.rel_posix));
    Ok(files)
}

/// Extract all lowercase identifier tokens and camelCase/snake_case/kebab-case sub-segments from
/// `content` so `Vault::register_repo_tokens` blocks fake-vs-existing-repo collisions.
pub(crate) fn extract_repo_tokens(content: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let raw = &content[start..i];
            if raw.len() >= 2 && raw.len() <= 128 {
                let lower = raw.to_ascii_lowercase();
                tokens.insert(lower);
                for seg in split_identifier_words(raw) {
                    if seg.len() >= 2 {
                        tokens.insert(seg);
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    tokens
}

/// Split an ASCII identifier into lowercase word segments respecting `_`, `-`, digits, and
/// camelCase/PascalCase/acronym boundaries (e.g., `HTTPPayrollClient` -> `http`, `payroll`, `client`).
pub(crate) fn split_identifier_words(ident: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in ident.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let chars: Vec<char> = part.chars().collect();
        let mut start = 0usize;
        for idx in 1..chars.len() {
            let prev = chars[idx - 1];
            let curr = chars[idx];
            let next = chars.get(idx + 1).copied();

            let boundary = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
                || (prev.is_ascii_alphabetic() && curr.is_ascii_digit())
                || (prev.is_ascii_digit() && curr.is_ascii_alphabetic())
                || (prev.is_ascii_uppercase()
                    && curr.is_ascii_uppercase()
                    && next.map_or(false, |n| n.is_ascii_lowercase()));

            if boundary {
                let seg: String = chars[start..idx].iter().collect();
                if !seg.is_empty() {
                    out.push(seg.to_ascii_lowercase());
                }
                start = idx;
            }
        }
        let tail: String = chars[start..].iter().collect();
        if !tail.is_empty() {
            out.push(tail.to_ascii_lowercase());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ensure_gitignore_creates_when_missing_and_is_idempotent() {
        let dir = TempDir::new().unwrap();
        assert!(ensure_gitignore_entry(dir.path()).unwrap());
        let content = fs::read_to_string(dir.path().join(".gitignore")).unwrap();
        assert_eq!(content, ".cosveil/\n");

        assert!(!ensure_gitignore_entry(dir.path()).unwrap());
        let content2 = fs::read_to_string(dir.path().join(".gitignore")).unwrap();
        assert_eq!(content2, ".cosveil/\n");
    }

    #[test]
    fn ensure_gitignore_handles_missing_trailing_newline_and_crlf() {
        let dir = TempDir::new().unwrap();
        let gi = dir.path().join(".gitignore");
        fs::write(&gi, "target/\r\n*.class").unwrap();

        assert!(ensure_gitignore_entry(dir.path()).unwrap());
        let content = fs::read_to_string(&gi).unwrap();
        assert_eq!(content, "target/\r\n*.class\r\n.cosveil/\r\n");

        assert!(!ensure_gitignore_entry(dir.path()).unwrap());
    }

    #[test]
    fn gitignore_rollback_only_undoes_our_append() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(".gitignore");
        let before = b"local/\r\n";
        let suffix = b".cosveil/\r\n";
        fs::write(&path, [before.as_slice(), &suffix[..3]].concat()).unwrap();
        undo_gitignore_append(&path, Some(before), suffix, true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);

        let edited = b"local/\r\n.cosveil/\r\nother/\r\n";
        let err = with_gitignore_entry(dir.path(), || {
            fs::write(&path, edited).unwrap();
            Err(CosveilError::Config("publication failed".into()))
        })
        .unwrap_err();
        assert!(err.to_string().contains("refusing to discard intervening edits"));
        assert_eq!(fs::read(&path).unwrap(), edited);
    }

    #[test]
    fn ensure_gitignore_recognizes_existing_variants_and_defeats_trailing_negation() {
        let dir = TempDir::new().unwrap();
        let gi = dir.path().join(".gitignore");

        // Commented-out entry does not count as active ignore.
        fs::write(&gi, "# .cosveil/\ntarget/\n").unwrap();
        assert!(ensure_gitignore_entry(dir.path()).unwrap());
        let content = fs::read_to_string(&gi).unwrap();
        assert_eq!(content, "# .cosveil/\ntarget/\n.cosveil/\n");

        // `.cosveil` without trailing slash is already sufficient.
        fs::write(&gi, "target/\n.cosveil\n").unwrap();
        assert!(!ensure_gitignore_entry(dir.path()).unwrap());

        // Trailing negation `!.cosveil/vault.json` MUST be defeated by appending `.cosveil/`.
        fs::write(&gi, ".cosveil/\n!.cosveil/vault.json\n").unwrap();
        assert!(ensure_gitignore_entry(dir.path()).unwrap());
        let updated = fs::read_to_string(&gi).unwrap();
        assert!(updated.ends_with(".cosveil/\n.cosveil/*\n"));
        // Second call is now idempotent.
        assert!(!ensure_gitignore_entry(dir.path()).unwrap());

        // Trailing negation `!.cosveil/` MUST also be defeated.
        fs::write(&gi, ".cosveil/\n!.cosveil/\n").unwrap();
        assert!(ensure_gitignore_entry(dir.path()).unwrap());
        assert!(!ensure_gitignore_entry(dir.path()).unwrap());
    }

    #[test]
    fn gitignore_matcher_supports_bracket_classes_and_fails_closed_on_bad_utf8() {
        let fixture = TempDir::new().unwrap();
        fs::write(fixture.path().join(".gitignore"),
            "# comment\ntarget/\n*.class\n!Keep.class\n/root_only\nbackup-[0-9].tar\nsecret_[a-z].env\nlog_[!0-9].txt\ncache_[^a-f].dat\n\\[literal\\].txt\n",
        ).unwrap();

        fs::create_dir(fixture.path().join("target")).unwrap();
        let query = IgnoreQuery::new(fixture.path()).unwrap();
        let ignored = |p: &str| {
            query
                .ignored(fixture.path(), &[p.to_owned()])
                .unwrap()
                .contains(p)
        };
        assert!(ignored("target"));
        assert!(ignored("target/SecretBuild.class"));
        assert!(ignored("src/App.class"));
        assert!(!ignored("src/Keep.class"));
        assert!(ignored("root_only"));
        assert!(!ignored("sub/root_only"));
        assert!(!ignored("src/App.java"));

        // Bracket classes (S5)
        assert!(ignored("backup-7.tar"));
        assert!(ignored("sub/backup-0.tar"));
        assert!(!ignored("backup-a.tar"));
        assert!(ignored("secret_k.env"));
        assert!(!ignored("secret_9.env"));
        assert!(ignored("log_x.txt"));
        assert!(!ignored("log_5.txt"));
        assert!(ignored("cache_z.dat"));
        assert!(!ignored("cache_b.dat"));
        assert!(ignored("[literal].txt"));

        // Fail closed on invalid UTF-8 nested `.gitignore`
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("sub/.gitignore"), &[0xFF, 0xFE, 0x80, 0x99]).unwrap();
        let err = walk_repo_files(dir.path(), &Config::default(), None).unwrap_err();
        assert!(
            err.to_string().contains("invalid UTF-8"),
            "expected invalid UTF-8 error, got: {}",
            err
        );
    }

    #[test]
    fn run_init_refuses_tracked_cosveil_and_leaves_no_new_vault() {
        let dir = TempDir::new().unwrap();
        let iso = IsolatedGitEnv::new().unwrap();
        let run = |args: &[&str]| {
            let out = iso.command(dir.path()).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let tmpl = iso.template_arg();
        run(&["init", &tmpl]);
        run(&["config", "user.name", "Tester"]);
        run(&["config", "user.email", "tester@example.invalid"]);
        fs::create_dir_all(dir.path().join(".cosveil")).unwrap();
        fs::write(dir.path().join(".cosveil/README.txt"), "tracked").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-m", "track cosveil"]);

        let err = run_init(&InitOptions {
            repo_root: dir.path().to_path_buf(),
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("already tracked"),
            "unexpected error: {}",
            err
        );
        // Must NOT have written vault.json!
        assert!(!vault_path(dir.path()).exists());
    }

    #[test]
    fn run_init_initializes_cosveil_and_preserves_existing_on_reinit() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".gitignore"), "target/\n*.class\n").unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/PayrollService.java"),
            "public class PayrollService { String kestrel = \"ok\"; }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("logo.png"),
            &[0x89, 0x50, 0x4E, 0x47, 0x00, 0x0A],
        )
        .unwrap();

        let report1 = run_init(&InitOptions {
            repo_root: dir.path().to_path_buf(),
        })
        .unwrap();
        assert!(report1.gitignore_updated);
        assert!(report1.config_path.is_file());
        assert!(report1.vault_path.is_file());
        assert!(shadow_state_path(dir.path()).is_file());
        assert_eq!(report1.files_scanned, 3);

        let vault1 = Vault::load(dir.path()).unwrap();
        assert!(vault1.reserved_repo_tokens.contains("kestrel"));
        assert!(vault1.reserved_repo_tokens.contains("payroll"));

        let cfg_raw = fs::read_to_string(&report1.config_path).unwrap();
        let custom_cfg = format!("# custom user note\n{}", cfg_raw);
        fs::write(&report1.config_path, &custom_cfg).unwrap();

        let report2 = run_init(&InitOptions {
            repo_root: dir.path().to_path_buf(),
        })
        .unwrap();
        assert!(!report2.gitignore_updated);
        assert_eq!(
            fs::read_to_string(&report1.config_path).unwrap(),
            custom_cfg
        );
        let vault2 = Vault::load(dir.path()).unwrap();
        assert_eq!(vault1.seed_hex, vault2.seed_hex);

        run_init_with_force(
            &InitOptions {
                repo_root: dir.path().to_path_buf(),
            },
            true,
        )
        .unwrap();
        assert!(!fs::read_to_string(&report1.config_path)
            .unwrap()
            .starts_with("# custom user note"));
    }

    #[test]
    fn run_init_rejects_invalid_glossary_collision() {
        let dir = TempDir::new().unwrap();
        let mut bad_cfg = Config::default();
        bad_cfg
            .stem_glossary
            .insert("payroll".to_string(), "xeno".to_string());
        bad_cfg
            .stem_glossary
            .insert("ledger".to_string(), "xeno".to_string());
        bad_cfg.save(dir.path()).unwrap();

        let err = run_init(&InitOptions {
            repo_root: dir.path().to_path_buf(),
        })
        .unwrap_err();
        assert!(err.to_string().contains("duplicate"));
    }

    #[test]
    fn split_identifier_words_handles_acronyms_and_delimiters() {
        assert_eq!(
            split_identifier_words("HTTPPayrollClient"),
            vec!["http", "payroll", "client"]
        );
        assert_eq!(
            split_identifier_words("getPayrollURL"),
            vec!["get", "payroll", "url"]
        );
        assert_eq!(
            split_identifier_words("PAYROLL_STATUS_PENDING"),
            vec!["payroll", "status", "pending"]
        );
    }
}
