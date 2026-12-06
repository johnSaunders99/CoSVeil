//! A case-folded name is not a filesystem identity. Index reserved objects and
//! their ancestors without opening their contents or walking unlisted directories.
use super::*;

#[cfg(windows)]
type Id = String; // volume + FILE_ID_128
#[cfg(unix)]
type Id = (u64, u64); // device + inode

#[derive(Default)]
pub(super) struct Entries(BTreeMap<PathBuf, Option<(Id, bool)>>);

impl Entries {
    fn get(&mut self, path: &Path) -> Result<Option<(Id, bool)>> {
        if let Some(entry) = self.0.get(path) {
            return Ok(entry.clone());
        }
        let entry = match fs::symlink_metadata(path) {
            Ok(m) if !crate::init::metadata_is_symlink_or_reparse(&m) => {
                #[cfg(windows)]
                let id =
                    crate::win_file_info::file_id(path).map_err(|e| CosveilError::io(path, e))?;
                #[cfg(unix)]
                let id = {
                    use std::os::unix::fs::MetadataExt;
                    (m.dev(), m.ino())
                };
                Some((id, m.is_dir()))
            }
            Ok(_) => None, // Historical link: do not follow it, even just to stat a child.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(CosveilError::io(path, e)),
        };
        self.0.insert(path.to_owned(), entry.clone());
        Ok(entry)
    }
}

struct Resolution {
    ids: Vec<Id>,      // root to deepest existing object, inclusive
    anchor: PathBuf,   // spelling of that object on this path
    remaining: String, // unresolved suffix relative to anchor
}

impl DestinationIdentity<'_> {
    fn resolve_objects(&mut self, relative: &str) -> Result<Resolution> {
        // Use the same native components as safe_join. An interior dot or
        // doubled separator is not a missing file; on Windows both slash
        // spellings resolve identically. Never accept a root, prefix or '..'.
        let mut parts = Vec::new();
        for component in Path::new(relative).components() {
            match component {
                std::path::Component::CurDir => (),
                std::path::Component::Normal(s) => parts.push(s.to_str().ok_or_else(|| {
                    CosveilError::Config("invalid restore inventory component".into())
                })?),
                _ => {
                    return Err(CosveilError::Config(
                        "non-relative restore inventory path".into(),
                    ))
                }
            }
        }
        if parts.is_empty() {
            return Err(CosveilError::Config("empty restore inventory path".into()));
        }
        let mut anchor = self.root.to_owned();
        let (id, mut directory) = self
            .entries
            .get(&anchor)?
            .ok_or_else(|| CosveilError::Config("cannot identify restore root".into()))?;
        let mut ids = vec![id];
        let mut consumed = 0;
        for part in &parts {
            if !directory
                || is_meta_path(part)
                || (cfg!(windows) && crate::slice::forbidden_component(part))
            {
                break;
            }
            let child = anchor.join(part);
            match self.entries.get(&child)? {
                Some((id, is_dir)) => {
                    ids.push(id);
                    anchor = child;
                    directory = is_dir;
                    consumed += 1;
                }
                None => break,
            }
        }
        Ok(Resolution {
            ids,
            anchor,
            remaining: parts[consumed..].join("/"),
        })
    }
}

#[derive(Default)]
pub(super) struct Reservations {
    existing: BTreeSet<Id>,
    ancestors: BTreeSet<Id>,
    // Missing recorded leaves may still have differently spelled, identical parents.
    missing: BTreeMap<Id, Tails>,
}

#[derive(Default)]
struct Tails {
    exact: BTreeSet<String>,
    folded: BTreeSet<String>,
}

impl Tails {
    fn overlaps(&self, path: &str, sensitive: bool) -> bool {
        let names = if sensitive { &self.exact } else { &self.folded };
        let key = case_key(path, sensitive);
        if key
            .match_indices('/')
            .map(|(i, _)| i)
            .chain(Some(key.len()))
            .any(|i| names.contains(&key[..i]))
        {
            return true;
        }
        let prefix = format!("{}/", key);
        names
            .range(prefix.clone()..)
            .next()
            .map_or(false, |s| s.starts_with(&prefix))
    }
}

impl Reservations {
    pub(super) fn new<'a>(
        fs: &mut DestinationIdentity,
        names: impl Iterator<Item = &'a str>,
    ) -> Result<Self> {
        let mut index = Self::default();
        for name in names {
            let mut path = fs.resolve_objects(name)?;
            if path.remaining.is_empty() {
                index.existing.insert(path.ids.pop().unwrap());
            } else {
                let tails = index
                    .missing
                    .entry(path.ids.last().unwrap().clone())
                    .or_default();
                tails.folded.insert(case_key(&path.remaining, false));
                tails.exact.insert(path.remaining);
            }
            index.ancestors.extend(path.ids);
        }
        Ok(index)
    }

    pub(super) fn overlaps(&self, fs: &mut DestinationIdentity, dest: &str) -> Result<bool> {
        let path = fs.resolve_objects(dest)?;
        if path.ids.iter().any(|id| self.existing.contains(id)) {
            return Ok(true); // exact object or descendant of a reserved object
        }
        let anchor = path.ids.last().unwrap();
        if path.remaining.is_empty() {
            return Ok(self.ancestors.contains(anchor)); // would cover a reservation
        }
        if let Some(tails) = self.missing.get(anchor) {
            // No child existed to supply an identity. Both suffixes start at
            // the same directory; prospective directories inherit its casing.
            let sensitive = fs.sensitivity(&path.anchor, false)?;
            return Ok(tails.overlaps(&path.remaining, sensitive));
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_objects_cover_ancestors_and_missing_suffixes_not_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let long = root.join("long_directory");
        let alias = root.join("alias");
        fs::create_dir(&long).unwrap();
        fs::create_dir(&alias).unwrap();
        fs::write(long.join("record.txt"), b"bytes").unwrap();
        fs::hard_link(long.join("record.txt"), alias.join("other.txt")).unwrap();
        let mut fs = DestinationIdentity::new(root);
        // A deterministic stand-in for filesystems with directory aliases
        // (e.g. 8.3 disabled on CI). File identities below are real hard links.
        let directory = fs.entries.get(&long).unwrap();
        fs.entries.0.insert(alias, directory);
        let index = Reservations::new(
            &mut fs,
            ["long_directory/record.txt", "long_directory/new/item.txt"].into_iter(),
        )
        .unwrap();
        for path in [
            "alias",
            "alias/other.txt",
            "alias/./other.txt",
            "alias//other.txt",
            "alias/other.txt/child",
            "alias/new",
            "alias/new/item.txt",
            "alias/new/item.txt/child",
        ] {
            assert!(index.overlaps(&mut fs, path).unwrap(), "{}", path);
        }
        #[cfg(windows)]
        assert!(index.overlaps(&mut fs, r"alias\other.txt").unwrap());
        for path in [
            "alias/sibling.txt",
            "alias/new/other.txt",
            "alias/newer",
            "outside/new/item.txt",
        ] {
            assert!(!index.overlaps(&mut fs, path).unwrap(), "{}", path);
        }
    }
}
