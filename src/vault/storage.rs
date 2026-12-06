//! The only writer of vault bytes, including export rollback. Readers don't
//! take a lock: replacement is atomic, and authentication precedes parsing.
use super::{
    envelope::{self, Envelope},
    external::{Provider, OPEN_ENV, SEAL_ENV},
    Vault, VAULT_SCHEMA_VERSION,
};
use crate::config::{atomic_write, vault_path};
use crate::crypto::{Secret, ITERATIONS};
use crate::init::{is_symlink_or_reparse, metadata_is_symlink_or_reparse};
use crate::output::reject_links;
use crate::types::{CosveilError, Result};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

pub(crate) const DEFAULT_ENV: &str = "COSVEIL_PASSPHRASE";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum LockMode {
    #[default]
    Plaintext,
    Builtin,
    External {
        label: Option<String>,
    },
}

impl Envelope<'_> {
    fn mode(&self) -> LockMode {
        match self {
            Self::Builtin(_) => LockMode::Builtin,
            Self::External(e) => LockMode::External {
                label: e.provider_label.clone(),
            },
        }
    }
}

/// Save bookkeeping is never serialized and is not part of mapping equality.
/// Each clone has its own expected revisions, so a stale clone cannot silently
/// advance when another clone saves. The mutex preserves Vault's Sync contract.
#[derive(Debug, Default)]
pub(super) struct Storage {
    mode: LockMode,
    revisions: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

impl Clone for Storage {
    fn clone(&self) -> Self {
        Self {
            mode: self.mode.clone(),
            revisions: std::sync::Mutex::new(
                self.revisions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            ),
        }
    }
}
impl PartialEq for Storage {
    fn eq(&self, other: &Self) -> bool {
        self.mode == other.mode
    }
}
impl Eq for Storage {}

impl Storage {
    pub(super) fn check_write_provider(&self) -> Result<()> {
        if matches!(self.mode, LockMode::External { .. }) {
            Provider::select(SEAL_ENV, None, &[])?;
        }
        Ok(())
    }
    fn remember(&self, path: &Path, digest: String) {
        self.revisions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(crate::init::normalize_path_for_guard(path), digest);
    }
    fn check(&self, path: &Path, current: Option<&Secret<Vec<u8>>>) -> Result<()> {
        let revisions = self.revisions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(expected) = revisions.get(&crate::init::normalize_path_for_guard(path)) {
            if current.map(|raw| crate::types::sha256_hex(&raw.0)).as_ref() != Some(expected) {
                return Err(error("vault changed since load; reload and retry"));
            }
        }
        Ok(())
    }
}

fn error(msg: &str) -> CosveilError {
    CosveilError::Vault(msg.into())
}

fn passphrase(name: Option<&str>, file: Option<&Path>, vault: &Path) -> Result<Secret<Vec<u8>>> {
    let data = match (name, file) {
        (Some(_), Some(_)) => return Err(error("choose one passphrase source")),
        (None, Some(path)) => {
            reject_links(path)?;
            let meta = fs::symlink_metadata(path).map_err(|e| CosveilError::io(path, e))?;
            if !meta.is_file() || metadata_is_symlink_or_reparse(&meta) {
                return Err(error("passphrase file must be a regular, non-linked file"));
            }
            if crate::types::normalize_fs_key(path) == crate::types::normalize_fs_key(vault) {
                return Err(error("the vault itself cannot be its passphrase file"));
            }
            let mut bytes = Secret(fs::read(path).map_err(|e| CosveilError::io(path, e))?);
            // Treat one terminal LF or CRLF as a line ending. Spaces (and
            // every other byte) are meaningful; never trim the passphrase.
            if bytes.0.last() == Some(&b'\n') {
                bytes.0.pop();
                if bytes.0.last() == Some(&b'\r') {
                    bytes.0.pop();
                }
            }
            bytes
        }
        (name, None) => {
            let name = name.unwrap_or(DEFAULT_ENV);
            if name.is_empty() || name.contains('=') || name.contains('\0') {
                return Err(error("invalid passphrase environment variable name"));
            }
            let value = env::var(name).map_err(|e| match e {
                env::VarError::NotPresent => CosveilError::Vault(format!(
                    "no passphrase: set {} or supply --passphrase-file to cosveil vault lock or cosveil vault unlock", name)),
                env::VarError::NotUnicode(_) => error("passphrase environment variable must be valid Unicode; use --passphrase-file for other bytes"),
            })?;
            Secret(value.into_bytes())
        }
    };
    if data.0.is_empty() {
        return Err(error(
            "empty passphrase refused; provide a nonempty passphrase",
        ));
    }
    Ok(data)
}

fn parse_plain(raw: &[u8]) -> Result<Vault> {
    Vault::from_json_str(std::str::from_utf8(raw).map_err(|_| error("vault JSON must be UTF-8"))?)
}

// Provider stdout is untrusted even on a successful exit. In particular,
// serde and integrity errors may quote private values; redact them here.
fn open_external(
    e: &envelope::External<'_>,
    provider: &Provider,
) -> Result<(Secret<Vec<u8>>, Vault)> {
    let payload = Secret(e.payload()?);
    let plain = provider.run(&payload.0)?;
    let vault = envelope::inspect(&plain.0)
        .and_then(|nested| match nested {
            None => parse_plain(&plain.0),
            Some(_) => Err(error("nested vault envelope")),
        })
        .map_err(|_| error("external provider returned invalid plaintext vault JSON"))?;
    Ok((plain, vault))
}

pub(super) fn load(path: &Path) -> Result<Vault> {
    let raw = read_destination(path)?.ok_or_else(|| error("vault file not found"))?;
    let vault = match envelope::inspect(&raw.0)? {
        None => parse_plain(&raw.0)?,
        Some(e) => {
            let mut vault = match &e {
                Envelope::Builtin(b) => {
                    parse_plain(&b.decrypt(&passphrase(None, None, path)?.0)?.0)?
                }
                Envelope::External(x) => {
                    open_external(x, &Provider::select(OPEN_ENV, None, &[])?)?.1
                }
            };
            vault.storage.mode = e.mode();
            vault
        }
    };
    vault
        .storage
        .remember(path, crate::types::sha256_hex(&raw.0));
    Ok(vault)
}

/// A forced init resets mappings, not encryption. Authenticate *before* init
/// changes its ignore rules, config, state, or source vault.
pub(super) fn authenticate_reset(path: &Path) -> Result<Storage> {
    let raw = read_destination(path)?.ok_or_else(|| error("source vault disappeared"))?;
    let mut state = Storage::default();
    if let Some(e) = envelope::destination(&raw.0)? {
        match &e {
            Envelope::Builtin(b) => {
                b.decrypt(&passphrase(None, None, path)?.0)?;
            }
            Envelope::External(x) => {
                open_external(x, &Provider::select(OPEN_ENV, None, &[])?)?;
            }
        }
        state.mode = e.mode();
    }
    state.remember(path, crate::types::sha256_hex(&raw.0));
    Ok(state)
}

/// Only cooperating writers need serialization; the protected section spans
/// reading the current storage mode, replacement, and any state-file rollback.
/// An empty, named sibling directory is acquired exclusively on Unix and NTFS.
/// Never steal it on timeout or recursively remove anything from it.
struct WriteGuard(PathBuf);

impl WriteGuard {
    fn path(path: &Path) -> Result<PathBuf> {
        let mut name = path
            .file_name()
            .ok_or_else(|| error("vault must be a file"))?
            .to_owned();
        name.push(".write-lock");
        Ok(path.with_file_name(name))
    }

    fn busy(guard: &Path) -> CosveilError {
        CosveilError::Vault(format!(
            "vault writer busy: retry; after an interrupted write, remove the empty '{}' directory only when no CoSVeil process is using it", guard.display()))
    }

    fn acquire(path: &Path) -> Result<Self> {
        let guard = Self::path(path)?;
        match fs::create_dir(&guard) {
            Ok(()) => Ok(Self(guard)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(Self::busy(&guard)),
            Err(e) => Err(CosveilError::io(guard, e)),
        }
    }
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn read_destination(path: &Path) -> Result<Option<Secret<Vec<u8>>>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CosveilError::io(path, e)),
        Ok(m) if !m.is_file() || metadata_is_symlink_or_reparse(&m) => Err(error(
            "vault must be a regular file, not a symlink or reparse point",
        )),
        Ok(_) => fs::read(path)
            .map(Secret)
            .map(Some)
            .map_err(|e| CosveilError::io(path, e)),
    }
}

pub(super) fn save_then<T>(
    vault: &Vault,
    path: &Path,
    require_existing: bool,
    publish: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if is_symlink_or_reparse(parent)? {
            return Err(error("refusing linked vault directory"));
        }
    }
    // Fail fast on busy/stale snapshots before using even a trusted provider.
    let guard = WriteGuard::path(path)?;
    if guard.exists() {
        return Err(WriteGuard::busy(&guard));
    }
    let previous = read_destination(path)?;
    vault.storage.check(path, previous.as_ref())?;
    if require_existing && previous.is_none() {
        return Err(error("source vault disappeared before publication"));
    }
    let envelope = match &previous {
        Some(raw) => envelope::destination(&raw.0)?,
        None => None,
    };
    let mode = match &envelope {
        Some(e) => {
            let dest = e.mode();
            if vault.storage.mode != LockMode::Plaintext && vault.storage.mode != dest {
                return Err(error(
                    "vault provider or label changed; refusing to switch lock mode",
                ));
            }
            dest
        }
        None if previous.is_some() && vault.storage.mode != LockMode::Plaintext => {
            return Err(error("vault is no longer locked; reload before saving"))
        }
        None => vault.storage.mode.clone(), // save-as inherits source protection
    };
    let mut data = Secret(vault.to_json_pretty()?.into_bytes());
    let next = match mode {
        LockMode::Plaintext => data,
        LockMode::Builtin => {
            let password = passphrase(None, None, path)?;
            if let Some(Envelope::Builtin(b)) = envelope {
                b.decrypt(&password.0)?;
            }
            Secret(envelope::encrypt(&mut data.0, &password.0)?)
        }
        LockMode::External { label } => {
            let seal = Provider::select(SEAL_ENV, None, &[])?;
            let open = Provider::select(OPEN_ENV, None, &[])?;
            if let Some(Envelope::External(x)) = envelope {
                open_external(&x, &open)?;
            }
            let payload = seal.run(&data.0)?;
            // An accidentally changed seal command must not replace the only
            // usable copy. Check the bytes, not just schema or process status.
            if open.run(&payload.0)?.0 != data.0 {
                return Err(error(
                    "external provider round-trip did not recover the updated vault",
                ));
            }
            Secret(envelope::external(&payload.0, label)?)
        }
    };
    // Validate/authenticate before any write, including creation of the lock.
    // Recheck the exact source revision under the guard before publishing.
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if is_symlink_or_reparse(parent)? {
            return Err(error("refusing linked vault directory"));
        }
        fs::create_dir_all(parent).map_err(|e| CosveilError::io(parent, e))?;
    }
    let _writer = WriteGuard::acquire(path)?;
    let current = read_destination(path)?;
    vault.storage.check(path, current.as_ref())?;
    if current.as_ref().map(|r| &r.0) != previous.as_ref().map(|r| &r.0) {
        return Err(error("vault changed during save; reload and retry"));
    }
    drop(current);
    atomic_write(path, &next.0)?;
    match publish() {
        Ok(value) => {
            vault
                .storage
                .remember(path, crate::types::sha256_hex(&next.0));
            Ok(value)
        }
        Err(e) => {
            // Restore exactly the bytes verified under this guard: a concurrent
            // lock/unlock can never be undone by replaying a plaintext snapshot.
            let rollback = match previous {
                Some(raw) => atomic_write(path, &raw.0),
                None => fs::remove_file(path).map_err(|e| CosveilError::io(path, e)),
            };
            match rollback {
                Ok(()) => Err(e),
                Err(r) => Err(CosveilError::Other(format!(
                    "{}; vault rollback failed: {}",
                    e, r
                ))),
            }
        }
    }
}

fn read_existing(path: &Path, repo: &Path) -> Result<Secret<Vec<u8>>> {
    read_destination(path)?.ok_or_else(|| CosveilError::NotInitialized(repo.to_path_buf()))
}

fn reject_extra_links(path: &Path) -> Result<()> {
    #[cfg(windows)]
    let count = crate::win_file_info::link_count(path).map_err(|e| CosveilError::io(path, e))?;
    #[cfg(unix)]
    let count = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(path)
            .map_err(|e| CosveilError::io(path, e))?
            .nlink()
    };
    #[cfg(not(any(windows, unix)))]
    let count = 1;
    if count != 1 {
        return Err(error("refusing to lock a multiply linked vault: another name would still expose the plaintext"));
    }
    Ok(())
}

pub(crate) enum LockAction<'a> {
    Builtin,
    External {
        cmd: Option<&'a str>,
        args: &'a [String],
        label: Option<&'a str>,
    },
    Unlock {
        cmd: Option<&'a str>,
        args: &'a [String],
    },
}

pub(crate) fn change_lock(
    repo: &Path,
    action: LockAction<'_>,
    env: Option<&str>,
    file: Option<&Path>,
) -> Result<()> {
    let path = vault_path(repo);
    reject_links(&path)?;
    let raw = read_existing(&path, repo)?;
    let locking = !matches!(action, LockAction::Unlock { .. });
    let next = match (action, envelope::inspect(&raw.0)?) {
        (LockAction::Unlock { .. }, None) => return Err(error("vault is already plaintext")),
        (LockAction::Builtin, None) => {
            reject_extra_links(&path)?;
            parse_plain(&raw.0)?;
            let password = passphrase(env, file, &path)?;
            // Seal the *original bytes*, including whitespace and extensions
            // from a newer writer, rather than canonicalizing a Vault struct.
            let mut copy = Secret(raw.0.clone());
            Secret(envelope::encrypt(&mut copy.0, &password.0)?)
        }
        (LockAction::External { cmd, args, label }, None) => {
            if let Some(label) = label {
                envelope::validate_label(label)?;
            }
            reject_extra_links(&path)?;
            parse_plain(&raw.0).map_err(|_| error("cannot seal invalid plaintext vault JSON"))?;
            let payload = Provider::select(SEAL_ENV, cmd, args)?.run(&raw.0)?;
            Secret(envelope::external(&payload.0, label.map(str::to_owned))?)
        }
        (LockAction::Unlock { cmd, .. }, Some(Envelope::Builtin(e))) => {
            if cmd.is_some() {
                return Err(error(
                    "--open-cmd cannot unlock a built-in vault; use its passphrase",
                ));
            }
            let plain = e.decrypt(&passphrase(env, file, &path)?.0)?;
            parse_plain(&plain.0)?;
            plain
        }
        (LockAction::Unlock { cmd, args }, Some(Envelope::External(e))) => {
            if env.is_some() || file.is_some() {
                return Err(error(
                    "passphrase options cannot unlock an external vault; use its open provider",
                ));
            }
            open_external(&e, &Provider::select(OPEN_ENV, cmd, args)?)?.0
        }
        (_, Some(_)) => return Err(error("vault is already locked")),
    };
    // No disk writes (even transient coordination files) on wrong password,
    // bad tag, malformed input, or missing randomness.
    reject_links(&path)?;
    let _writer = WriteGuard::acquire(&path)?;
    if read_existing(&path, repo)?.0 != raw.0 {
        return Err(error(
            "vault changed during lock/unlock; retry with the current vault",
        ));
    }
    if locking {
        reject_extra_links(&path)?;
    }
    // NamedTempFile in atomic_write uses mode 0600 on Unix, from creation.
    atomic_write(&path, &next.0)?;
    println!(
        "{}",
        if locking {
            "Vault locked."
        } else {
            "Vault unlocked (plaintext)."
        }
    );
    Ok(())
}

pub(crate) fn status(repo: &Path, json: bool) -> Result<()> {
    let path = vault_path(repo);
    reject_links(&path)?;
    let raw = read_existing(&path, repo)?;
    match envelope::inspect(&raw.0)? {
        None => {
            parse_plain(&raw.0)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({"state":"plaintext", "locked":false, "schema_version":VAULT_SCHEMA_VERSION})
                );
            } else {
                println!("Vault: plaintext (schema v{})", VAULT_SCHEMA_VERSION);
            }
        }
        Some(Envelope::Builtin(_)) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"state":"locked", "locked":true, "format_version":envelope::VERSION,
                    "cipher":envelope::CIPHER, "kdf":envelope::KDF, "iterations":ITERATIONS})
                );
            } else {
                println!(
                    "Vault: locked (format v{}, {}, {}, {} iterations; tag not checked by status)",
                    envelope::VERSION,
                    envelope::CIPHER,
                    envelope::KDF,
                    ITERATIONS
                );
            }
        }
        Some(Envelope::External(e)) => {
            if json {
                let mut report = serde_json::json!({"state":"locked","locked":true,"format_version":envelope::EXTERNAL_VERSION,"provider":"external"});
                if let Some(label) = e.provider_label {
                    report["provider_label"] = label.into();
                }
                println!("{}", report);
            } else {
                let label = e
                    .provider_label
                    .map(|s| format!(": {}", s))
                    .unwrap_or_default();
                println!(
                    "Vault: locked (format v{}, external provider{}; provider not run by status)",
                    envelope::EXTERNAL_VERSION,
                    label
                );
            }
        }
    }
    Ok(())
}
