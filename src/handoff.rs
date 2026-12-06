//! Audit the bytes that will be published. Never copy the local Git database and
//! never remove or replace an existing destination before audit succeeds.
use crate::audit::{audit_inspection, AuditExtraOptions, AuditOptions};
use crate::config::{self, ShadowStateStore};
use crate::export::{create_private_dir, private_handoff_staging, TempDirGuard};
use crate::init::{
    is_symlink_or_reparse, metadata_is_symlink_or_reparse, normalize_path_for_guard,
    verify_cosveil_dir_not_symlinked,
};
use crate::types::{AuditReport, CosveilError, Result};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

fn invalid(s: &str) -> CosveilError {
    CosveilError::Config(s.into())
}
fn reject_link(path: &Path) -> Result<()> {
    // Ancestors outside the chosen tree may be non-enumerable (or OS aliases such as /tmp).
    // The caller resolves the actual parent for all overlap checks and publication.
    if is_symlink_or_reparse(path)? {
        return Err(invalid("handoff refuses linked paths"));
    }
    Ok(())
}
fn overlap(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        // Real file identity also covers case-insensitive and differently-normalized macOS names.
        use std::os::unix::fs::MetadataExt;
        let ancestor_of = |parent: &Path, child: &Path| {
            fs::metadata(parent).ok().map_or(false, |p| {
                child.ancestors().any(|c| {
                    fs::metadata(c)
                        .ok()
                        .map_or(false, |m| p.dev() == m.dev() && p.ino() == m.ino())
                })
            })
        };
        if ancestor_of(a, b) || ancestor_of(b, a) {
            return true;
        }
    }
    let a = normalize_path_for_guard(a);
    let b = normalize_path_for_guard(b);
    let (a, b) = (Path::new(&a), Path::new(&b));
    a.starts_with(b) || b.starts_with(a)
}
#[cfg(any(unix, test))]
fn unix_identity(dev: u64, ino: u64, created: io::Result<std::time::SystemTime>) -> Option<String> {
    // Inodes can be reused. Never persist a weak or synthetic birth time.
    let born = created
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    if born == 0 {
        None
    } else {
        Some(format!("unix:{}:{}:{}", dev, ino, born))
    }
}

/// A fresh publication needs no prior identity. Replacing a nonempty directory does.
fn require_owned(recorded: Option<&String>, observed: Option<String>) -> Result<()> {
    match observed {
        None => Err(invalid(
            "cannot verify directory identity on this filesystem; use a fresh destination",
        )),
        Some(id) if recorded == Some(&id) => Ok(()),
        _ => Err(invalid(
            "non-empty destination is not a previously published handoff from this repository",
        )),
    }
}

#[cfg(unix)]
fn directory_id(path: &Path) -> Result<Option<String>> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path).map_err(|e| CosveilError::io(path, e))?;
    Ok(unix_identity(m.dev(), m.ino(), m.created()))
}
#[cfg(windows)]
fn directory_id(path: &Path) -> Result<Option<String>> {
    crate::win_file_info::file_id(path).map(Some).map_err(|e| CosveilError::io(path, e))
}
fn private_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.write(true).create_new(true).open(path)
}

fn walk(source: &Path, stage: Option<&Path>) -> Result<()> {
    let mut it = WalkDir::new(source)
        .min_depth(1)
        .follow_links(false)
        .into_iter();
    while let Some(item) = it.next() {
        let e = item.map_err(|_| invalid("unreadable handoff directory entry"))?;
        let p = e.path();
        let meta = fs::symlink_metadata(p).map_err(|e| CosveilError::io(p, e))?;
        if metadata_is_symlink_or_reparse(&meta) {
            return Err(invalid("handoff refuses symlinks and reparse points"));
        }
        let name = e.file_name().to_string_lossy();
        if name.to_ascii_lowercase().starts_with(".cosveil-backup-ingest-") {
            return Err(invalid("handoff refuses ingest recovery data; finish recovery locally first"));
        }
        if name.eq_ignore_ascii_case(".git") {
            if stage.is_some() && e.depth() == 1 && name == ".git" && meta.is_dir() {
                it.skip_current_dir();
                continue;
            }
            return Err(invalid("handoff refuses nested or unrelated Git metadata"));
        }
        if name.eq_ignore_ascii_case(".cosveil") {
            return Err(invalid("handoff refuses private .cosveil metadata"));
        }
        if !meta.is_dir() && !meta.is_file() {
            return Err(invalid("handoff refuses non-regular files"));
        }
        if let Some(stage) = stage {
            let dest = stage.join(
                p.strip_prefix(source)
                    .map_err(|_| invalid("unsafe handoff entry"))?,
            );
            if meta.is_dir() {
                create_private_dir(&dest).map_err(|e| CosveilError::io(&dest, e))?;
            } else {
                // Copy only the primary data stream, not NTFS alternate streams or xattrs.
                let mut f = fs::File::open(p).map_err(|e| CosveilError::io(p, e))?;
                let mut out = private_file(&dest).map_err(|e| CosveilError::io(&dest, e))?;
                io::copy(&mut f, &mut out).map_err(|e| CosveilError::io(&dest, e))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = if meta.permissions().mode() & 0o111 != 0 {
                        0o700
                    } else {
                        0o600
                    };
                    fs::set_permissions(&dest, fs::Permissions::from_mode(mode))
                        .map_err(|e| CosveilError::io(&dest, e))?;
                }
            }
        }
    }
    Ok(())
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish(
    repo: &Path,
    source: &Path,
    out: &Path,
    vault: Option<PathBuf>,
    config: Option<PathBuf>,
    force: bool,
    extra: &AuditExtraOptions,
) -> Result<AuditReport> {
    reject_link(repo)?;
    verify_cosveil_dir_not_symlinked(repo)?;
    reject_link(source)?;
    reject_link(out)?;
    let store = ShadowStateStore::load(repo)?;
    if !source.is_dir() || !source.join(".git").is_dir() || store.find_for_shadow(source).is_none()
    {
        return Err(invalid(
            "expected a recorded local shadow; pass --repo pointing to its original repository",
        ));
    }
    // Resolve an existing parent before constructing staging paths (including ../ siblings).
    let abs = std::env::current_dir()?.join(out);
    let parent = abs
        .parent()
        .ok_or_else(|| invalid("invalid handoff destination"))?
        .canonicalize()
        .map_err(|e| CosveilError::io(&abs, e))?;
    let out = parent.join(
        abs.file_name()
            .ok_or_else(|| invalid("invalid handoff name"))?,
    );
    if vault
        .iter()
        .chain(config.iter())
        .any(|input| overlap(&out, input))
        || overlap(&out, source)
        || overlap(&out, repo)
        || out.components().any(|c| {
            let s = c.as_os_str().to_string_lossy();
            s.eq_ignore_ascii_case(".git") || s.eq_ignore_ascii_case(".cosveil")
        })
    {
        return Err(invalid(
            "handoff destination overlaps the original, shadow or metadata",
        ));
    }
    for other in store.exports.values() {
        if overlap(&out, Path::new(&other.shadow_dir)) {
            return Err(invalid("destination overlaps a recorded shadow"));
        }
    }
    let check_destination = |entry: &Path| -> Result<()> {
        reject_link(entry)?;
        if entry.exists() {
            if !entry.is_dir() {
                return Err(invalid("destination is not a directory"));
            }
            if fs::read_dir(entry)?.next().is_some() {
                if !force {
                    return Err(invalid("non-empty destination; --force required"));
                }
                require_owned(
                    store.handoffs.get(&normalize_path_for_guard(&out)),
                    directory_id(entry)?,
                )?;
                walk(entry, None)?;
            }
        }
        Ok(())
    };
    check_destination(&out)?;
    let temp_path = private_handoff_staging(&out)?;
    let mut tmp = TempDirGuard::new(temp_path.clone());
    let stage = temp_path.join("candidate");
    create_private_dir(&stage)?;
    walk(source, Some(&stage))?;
    let (mut report, _) = audit_inspection(
        &AuditOptions {
            shadow_dir: stage.clone(),
            vault_path: vault,
            config_path: Some(config.unwrap_or_else(|| config::config_path(repo))),
            json_output: false,
        },
        extra,
        false,
        Some(repo),
    )?;
    report.target_dir = out.clone();
    if !report.passed {
        tmp.close()?;
        return Ok(report);
    }
    check_destination(&out)?;
    let approved_id = directory_id(&stage)?;
    let backup = temp_path.join("previous");
    let had = out.exists();
    if had {
        fs::rename(&out, &backup).map_err(|e| CosveilError::io(&out, e))?;
        // Validate the actual object moved into private staging, not just the
        // directory observed at this pathname before the rename.
        if let Err(err) = check_destination(&backup) {
            if out.exists() || fs::rename(&backup, &out).is_err() {
                tmp.disarm();
                return Err(CosveilError::Other(format!(
                    "destination changed; retained previous directory at {}",
                    backup.display()
                )));
            }
            return Err(err);
        }
    }
    if let Err(e) = fs::rename(&stage, &out) {
        if had && fs::rename(&backup, &out).is_err() {
            tmp.disarm();
            let recovery = backup;
            return Err(CosveilError::Other(format!(
                "handoff failed; previous directory retained at {}",
                recovery.display()
            )));
        }
        return Err(CosveilError::io(&out, e));
    }
    // State is committed only after audit and publication. Keep the old directory
    // available until the local ownership record has been atomically persisted.
    let record = (|| -> Result<()> {
        verify_cosveil_dir_not_symlinked(repo)?;
        let mut latest = ShadowStateStore::load(repo)?;
        let key = normalize_path_for_guard(&out);
        match approved_id {
            Some(id) => {
                latest.handoffs.insert(key, id);
            }
            None => {
                // Do not retain a previous object's ownership at a reused pathname.
                latest.handoffs.remove(&key);
            }
        }
        latest.save(repo)?;
        Ok(())
    })();
    if let Err(err) = record {
        if fs::rename(&out, &stage).is_err() || (had && fs::rename(&backup, &out).is_err()) {
            tmp.disarm();
            return Err(CosveilError::Other(format!(
                "could not record handoff or roll back; inspect {} and {}: {}",
                out.display(),
                temp_path.display(),
                err
            )));
        }
        return Err(err);
    }
    tmp.close()?;
    Ok(report)
}

#[cfg(test)]
#[test]
fn unavailable_unix_birth_time_never_authorizes_replacement() {
    let weak_record = String::from("unix:42:7:");
    let unavailable = || io::Error::new(io::ErrorKind::Unsupported, "no directory birth time");
    for record in [None, Some(&weak_record)] {
        let observed = unix_identity(42, 7, Err(unavailable()));
        assert_eq!(observed, None);
        let err = require_owned(record, observed).unwrap_err();
        assert!(err.to_string().contains("fresh destination"));
    }
    // The legacy dev/inode-only record cannot authorize a new, strong identity either.
    let born = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1);
    let reliable = unix_identity(42, 7, Ok(born)).unwrap();
    assert!(require_owned(Some(&weak_record), Some(reliable.clone())).is_err());
    assert!(require_owned(Some(&reliable), Some(reliable.clone())).is_ok());
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn candidate_is_private_before_any_data_is_written() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("stage");
        create_private_dir(&dir).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o077, 0);
        let candidate = private_file(&dir.join("candidate")).unwrap();
        assert_eq!(
            candidate.metadata().unwrap().permissions().mode() & 0o077,
            0
        );
        assert_eq!(candidate.metadata().unwrap().len(), 0);
    }
}
