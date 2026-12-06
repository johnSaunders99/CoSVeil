//! Preflight both trees, keep rollback links on their own filesystems and use
//! restore's atomic publisher (including its Windows ACL/stream preservation).
use super::{bad, regular, target};
use crate::restore::file_write::{self, Destination};
use crate::types::{CosveilError, Result};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub(super) struct Change<'a> {
    pub root: &'a Path,
    pub path: &'a str,
    pub before: Option<&'a [u8]>,
    pub after: Option<&'a [u8]>,
}
impl Change<'_> {
    fn check(&self) -> Result<PathBuf> {
        let p = target(self.root, self.path)?;
        let meta = regular(&p)?;
        match (self.before, meta) {
            (None, None) => (),
            (Some(expected), Some(m))
                if !m.permissions().readonly()
                    && fs::read(&p).map_err(|e| CosveilError::io(&p, e))? == expected =>
            {
                ()
            }
            _ => {
                return Err(bad(
                    "destination changed since planning, is read-only, or already exists",
                ))
            }
        }
        Ok(p)
    }
}
fn parents(dir: &Path, created: &mut Vec<PathBuf>) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        parents(parent, created)?;
    }
    fs::create_dir(dir).map_err(|e| CosveilError::io(dir, e))?;
    created.push(dir.into());
    Ok(())
}

pub(super) fn publish(batch: &[Change]) -> Result<()> {
    for change in batch {
        change.check()?;
    }
    let mut dirs = Vec::new();
    let mut done: Vec<(PathBuf, Option<TempDir>)> = Vec::new();
    let result = (|| {
        for change in batch {
            let p = change.check()?;
            let parent = p.parent().unwrap();
            parents(parent, &mut dirs)?;
            let backup = if change.before.is_some() {
                let d = tempfile::Builder::new()
                    .prefix(".cosveil-backup-ingest-")
                    .tempdir_in(parent)?;
                fs::hard_link(&p, d.path().join("before")).map_err(|e| CosveilError::io(&p, e))?;
                Some(d)
            } else {
                None
            };
            if let Some(bytes) = change.after {
                let mode = if backup.is_some() {
                    Destination::Existing
                } else {
                    Destination::New
                };
                file_write::publish(&p, bytes, mode).map_err(|e| CosveilError::io(&p, e))?;
            } else {
                fs::remove_file(&p).map_err(|e| CosveilError::io(&p, e))?;
            }
            done.push((p, backup));
        }
        Ok(())
    })();
    if let Err(err) = result {
        let mut failed = Vec::new();
        for (path, backup) in done.into_iter().rev() {
            match backup {
                Some(dir) => {
                    if fs::rename(dir.path().join("before"), &path).is_err() {
                        failed.push(dir.into_path());
                    }
                }
                None if fs::remove_file(&path).is_err() => failed.push(path),
                None => (),
            }
        }
        for dir in dirs.into_iter().rev() {
            let _ = fs::remove_dir(dir);
        }
        if !failed.is_empty() {
            return Err(CosveilError::Other(format!(
                "{}; rollback incomplete; inspect local recovery paths: {:?}",
                err, failed
            )));
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_late_preimage_mismatch_restores_replaced_and_deleted_files_and_new_dirs() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        fs::write(r.join("existing"), b"one").unwrap();
        fs::write(r.join("delete"), b"two").unwrap();
        // Both preimages match in the initial preflight. The last, stale action
        // forces the same recovery path as an error on a later filesystem write.
        let change = |path, before: Option<&'static [u8]>, after: Option<&'static [u8]>| Change {
            root: r,
            path,
            before,
            after,
        };
        let batch = [
            change("existing", Some(b"one"), Some(b"changed")),
            change("new/child", None, Some(b"created")),
            change("delete", Some(b"two"), None),
            change("existing", Some(b"one"), Some(b"later")),
        ];
        assert!(publish(&batch).is_err());
        assert_eq!(fs::read(r.join("existing")).unwrap(), b"one");
        assert_eq!(fs::read(r.join("delete")).unwrap(), b"two");
        assert_eq!(fs::read_dir(r).unwrap().count(), 2);
    }
}
