//! The only writer of vault bytes, including export rollback. Readers don't
//! take a lock: replacement is atomic, and authentication precedes parsing.
use super::{envelope, Vault, VAULT_SCHEMA_VERSION};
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

/// Save bookkeeping is never serialized and is not part of mapping equality.
/// Each clone has its own expected revisions, so a stale clone cannot silently
/// advance when another clone saves. The mutex preserves Vault's Sync contract.
#[derive(Debug, Default)]
pub(super) struct Storage {
    pub(super) locked: bool,
    revisions: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

impl Clone for Storage {
    fn clone(&self) -> Self {
        Self {
            locked: self.locked,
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
        self.locked == other.locked
    }
}
impl Eq for Storage {}

impl Storage {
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

pub(super) fn load(path: &Path) -> Result<Vault> {
    let raw = read_destination(path)?.ok_or_else(|| error("vault file not found"))?;
    let vault = match envelope::inspect(&raw.0)? {
        None => parse_plain(&raw.0)?,
        Some(e) => {
            let plain = e.decrypt(&passphrase(None, None, path)?.0)?;
            let mut vault = parse_plain(&plain.0)?;
            vault.storage.locked = true;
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
        e.decrypt(&passphrase(None, None, path)?.0)?;
        state.locked = true;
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
    fn acquire(path: &Path) -> Result<Self> {
        let mut name = path
            .file_name()
            .ok_or_else(|| error("vault must be a file"))?
            .to_owned();
        name.push(".write-lock");
        let guard = path.with_file_name(name);
        match fs::create_dir(&guard) {
            Ok(()) => Ok(Self(guard)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(CosveilError::Vault(format!(
                "vault writer busy: retry; after an interrupted write, remove the empty '{}' directory only when no CoSVeil process is using it", guard.display()))),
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
    let mut data = Secret(vault.to_json_pretty()?.into_bytes());
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if is_symlink_or_reparse(parent)? {
            return Err(error("refusing linked vault directory"));
        }
        fs::create_dir_all(parent).map_err(|e| CosveilError::io(parent, e))?;
    }
    let _writer = WriteGuard::acquire(path)?;
    let previous = read_destination(path)?;
    vault.storage.check(path, previous.as_ref())?;
    if require_existing && previous.is_none() {
        return Err(error("source vault disappeared before publication"));
    }
    let envelope = match &previous {
        Some(raw) => envelope::destination(&raw.0)?,
        None => None,
    };
    let digest = if envelope.is_some() || vault.storage.locked {
        // Never silently downgrade an opened vault, even on save-as or if
        // its file disappeared. Nor may a fresh object overwrite a locked
        // destination under an unverified (possibly different) passphrase.
        if vault.storage.locked && previous.is_some() && envelope.is_none() {
            return Err(error("vault is no longer locked; reload before saving"));
        }
        let password = passphrase(None, None, path)?;
        if let Some(e) = envelope {
            e.decrypt(&password.0)?;
        }
        let encoded = envelope::encrypt(&mut data.0, &password.0)?;
        atomic_write(path, &encoded)?;
        crate::types::sha256_hex(&encoded)
    } else {
        atomic_write(path, &data.0)?;
        crate::types::sha256_hex(&data.0)
    };
    match publish() {
        Ok(value) => {
            vault.storage.remember(path, digest);
            Ok(value)
        }
        Err(e) => {
            // Restore exactly the bytes read under this guard: a concurrent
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

pub(crate) fn change_lock(
    repo: &Path,
    locking: bool,
    env: Option<&str>,
    file: Option<&Path>,
) -> Result<()> {
    let path = vault_path(repo);
    reject_links(&path)?;
    let raw = read_existing(&path, repo)?;
    let next = match (locking, envelope::inspect(&raw.0)?) {
        (true, Some(_)) => return Err(error("vault is already locked")),
        (false, None) => return Err(error("vault is already plaintext")),
        (true, None) => {
            reject_extra_links(&path)?;
            parse_plain(&raw.0)?;
            let password = passphrase(env, file, &path)?;
            // Seal the *original bytes*, including whitespace and extensions
            // from a newer writer, rather than canonicalizing a Vault struct.
            let mut copy = Secret(raw.0.clone());
            Secret(envelope::encrypt(&mut copy.0, &password.0)?)
        }
        (false, Some(e)) => {
            let plain = e.decrypt(&passphrase(env, file, &path)?.0)?;
            parse_plain(&plain.0)?;
            plain
        }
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
    let locked = envelope::inspect(&raw.0)?.is_some();
    if !locked {
        parse_plain(&raw.0)?;
    }
    if json {
        let report = if locked {
            serde_json::json!({"state":"locked", "locked":true, "format_version":envelope::VERSION,
                "cipher":envelope::CIPHER, "kdf":envelope::KDF, "iterations":ITERATIONS})
        } else {
            serde_json::json!({"state":"plaintext", "locked":false, "schema_version":VAULT_SCHEMA_VERSION})
        };
        println!("{}", report);
    } else if locked {
        println!(
            "Vault: locked (format v{}, {}, {}, {} iterations; tag not checked by status)",
            envelope::VERSION,
            envelope::CIPHER,
            envelope::KDF,
            ITERATIONS
        );
    } else {
        println!("Vault: plaintext (schema v{})", VAULT_SCHEMA_VERSION);
    }
    Ok(())
}
