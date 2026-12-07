//! Local navigation only. Don't follow repository links, junctions or special files.
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

fn linked(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    m.file_type().is_symlink()
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Expected a regular local path without links.",
    )
}

// Inspect ancestors from the filesystem root *before* resolving any child.
fn ancestry(path: &Path) -> io::Result<()> {
    for p in path
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        if !crate::os_path::is_macos_system_root_ancestor(p, path)
            && linked(&fs::symlink_metadata(p)?)
        {
            return Err(invalid());
        }
    }
    Ok(())
}

#[cfg(windows)]
type Identity = (u64, [u8; 16]);
#[cfg(unix)]
type Identity = (u64, u64);

fn identity(f: &fs::File) -> io::Result<Identity> {
    #[cfg(windows)]
    {
        crate::win_handle::identity(f)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = f.metadata()?;
        Ok((m.dev(), m.ino()))
    }
}
fn open_read(path: &Path) -> io::Result<fs::File> {
    let mut opt = fs::File::options();
    opt.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opt.custom_flags(0x0020_0000);
    } // OPEN_REPARSE_POINT
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Don't follow a substituted link or block on a FIFO.
        opt.custom_flags(crate::unix_flags::O_NOFOLLOW | crate::unix_flags::O_NONBLOCK);
    }
    opt.open(path)
}

/// Pin the directory object so its inode/file ID cannot be recycled during a session.
pub(crate) struct RepositoryDir(fs::File);
impl RepositoryDir {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        ancestry(&path)?;
        #[cfg(windows)]
        let dir = crate::win_handle::open_attributes(&path)?;
        #[cfg(unix)]
        let dir = open_read(&path)?;
        let m = dir.metadata()?;
        if !m.is_dir() || linked(&m) {
            return Err(invalid());
        }
        Ok(Self(dir))
    }
    pub(crate) fn matches(&self, path: &Path) -> io::Result<bool> {
        Ok(identity(&self.0)? == identity(&Self::open(path)?.0)?)
    }
}

fn regular_single(f: &fs::File) -> io::Result<()> {
    let m = f.metadata()?;
    #[cfg(windows)]
    let links = crate::win_handle::link_count(f)?;
    #[cfg(unix)]
    let links = std::os::unix::fs::MetadataExt::nlink(&m);
    if !m.is_file() || linked(&m) || links != 1 {
        return Err(invalid());
    }
    Ok(())
}

fn patch_identity(path: &Path) -> io::Result<Identity> {
    ancestry(path)?;
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || linked(&m) {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.nlink() != 1 {
            return Err(invalid());
        }
        Ok((m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        // Stable MetadataExt doesn't expose FILE_ID_128. Stat the name without
        // following it, using the same attributes-only handle for type, links and ID.
        let object = crate::win_handle::open_attributes(path)?;
        regular_single(&object)?;
        identity(&object)
    }
}
fn hidden(name: &str) -> bool {
    [".git", ".cosveil", "target", "node_modules"]
        .iter()
        .any(|s| name.eq_ignore_ascii_case(s))
}

#[derive(Default)]
pub struct Index {
    pub files: Vec<String>,
    pub skipped: usize,
    pub truncated: bool,
}
pub fn index(root: &Path) -> io::Result<Index> {
    ancestry(&std::path::absolute(root)?)?;
    let m = fs::symlink_metadata(root)?;
    if linked(&m) || !m.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Choose a regular repository directory.",
        ));
    }
    let mut result = Index::default();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        let entries = match ancestry(&dir).and_then(|_| fs::read_dir(&dir)) {
            Ok(e) => e,
            Err(e) if dir == root => return Err(e),
            Err(_) => {
                result.skipped += 1;
                continue;
            }
        };
        for entry in entries {
            let Ok(e)=entry else {result.skipped+=1;continue;};
            let path = e.path();
            if hidden(&e.file_name().to_string_lossy()) {
                continue;
            }
            let Ok(meta)=fs::symlink_metadata(&path) else {result.skipped+=1;continue;};
            if linked(&meta) {
                continue;
            }
            if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                let rel = path.strip_prefix(root).expect("enumerated child");
                if let Some(name) = rel.to_str() {
                    // CLI --only uses comma delimiters. Never turn one selected name into two.
                    if name.contains(',') || (cfg!(unix) && name.contains('\\')) {
                        result.skipped += 1;
                        continue;
                    }
                    result
                        .files
                        .push(name.replace(std::path::MAIN_SEPARATOR, "/"));
                } else {
                    result.skipped += 1;
                }
            }
            if result.files.len() >= 100_000 {
                result.truncated = true;
                break;
            }
        }
        if result.truncated {
            break;
        }
    }
    result.files.sort();
    Ok(result)
}
pub fn directories(root: &Path) -> io::Result<Vec<PathBuf>> {
    let original = RepositoryDir::open(root)?;
    let mut paths = Vec::new();
    for entry in fs::read_dir(root)? {
        let e = entry?;
        let p = e.path();
        if !hidden(&e.file_name().to_string_lossy())
            && fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir() && !linked(&m))
        {
            paths.push(p);
        }
    }
    if !original.matches(root)? {
        return Err(invalid());
    }
    paths.sort();
    Ok(paths)
}
pub fn load_patch(path: &Path) -> Result<String, &'static str> {
    let path = std::path::absolute(path).map_err(|_| "Cannot locate this patch.")?;
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if !["diff", "patch"]
        .iter()
        .any(|s| ext.eq_ignore_ascii_case(s))
    {
        return Err("Drop a .diff or .patch file.");
    }
    for p in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        if p.file_name().is_some_and(|s| {
            [".cosveil", ".git"]
                .iter()
                .any(|n| s.to_string_lossy().eq_ignore_ascii_case(n))
        }) {
            return Err("Choose a regular patch outside private metadata and linked paths.");
        }
    }
    let before = patch_identity(&path).map_err(|_| PATCH_REFUSED)?;
    let file = open_read(&path).map_err(|_| PATCH_REFUSED)?;
    read_checked_patch(&path, before, file)
}
const PATCH_REFUSED: &str = "Choose an unchanged, regular, single-link patch outside linked paths.";
fn read_checked_patch(
    path: &Path,
    before: Identity,
    file: fs::File,
) -> Result<String, &'static str> {
    regular_single(&file).map_err(|_| PATCH_REFUSED)?;
    if identity(&file).map_err(|_| PATCH_REFUSED)? != before
        || patch_identity(path).map_err(|_| PATCH_REFUSED)? != before
    {
        return Err(PATCH_REFUSED);
    }
    let mut bytes = Vec::new();
    (&file)
        .take(crate::runner::INPUT_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Cannot read this patch.")?;
    if bytes.len() > crate::runner::INPUT_LIMIT {
        return Err("Patch exceeds the CLI's 16 MiB limit.");
    }
    if patch_identity(path).map_err(|_| PATCH_REFUSED)? != before {
        return Err(PATCH_REFUSED);
    }
    String::from_utf8(bytes).map_err(|_| "Use a UTF-8 unified diff.")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checklist_never_enters_private_or_build_trees() {
        let d = tempfile::tempdir().unwrap();
        for dir in [
            ".git",
            ".cosveil",
            "gui/target",
            "target",
            "node_modules",
            "src",
        ] {
            fs::create_dir_all(d.path().join(dir)).unwrap();
            fs::write(d.path().join(dir).join("one.txt"), "test").unwrap();
        }
        fs::write(d.path().join("a,b"), "").unwrap();
        let i = index(d.path()).unwrap();
        assert_eq!(i.files, ["src/one.txt"]);
        assert_eq!(i.skipped, 1);
        let p = d.path().join("reply.diff");
        fs::write(&p, "--- a/x\n").unwrap();
        assert_eq!(load_patch(&p).unwrap(), "--- a/x\n");
        let alias = d.path().join("alias.patch");
        fs::hard_link(&p, &alias).unwrap();
        assert!(load_patch(&alias).is_err());
        let p = d.path().join(".cosveil/private.diff");
        fs::write(&p, "private").unwrap();
        assert!(load_patch(&p).is_err());
    }
    #[test]
    fn wrong_open_handle_and_replaced_path_are_both_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("review.patch");
        let q = d.path().join("other.patch");
        fs::write(&p, "one").unwrap();
        fs::write(&q, "two").unwrap();
        let before = patch_identity(&p).unwrap();
        assert_eq!(
            read_checked_patch(&p, before, open_read(&q).unwrap()),
            Err(PATCH_REFUSED)
        );
        let pinned = open_read(&p).unwrap();
        fs::rename(&p, d.path().join("old")).unwrap();
        fs::rename(&q, &p).unwrap();
        assert_eq!(read_checked_patch(&p, before, pinned), Err(PATCH_REFUSED));
    }
    #[test]
    fn linked_picker_ancestor_is_not_enumerated() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        let link = d.path().join("alias");
        fs::create_dir_all(real.join("nested/child")).unwrap();
        fs::write(real.join("nested/input.patch"), "private").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(windows)]
        match std::os::windows::fs::symlink_dir(&real, &link) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(1314) => return, // Windows lacks symlink privilege
            Err(e) => panic!("symlink fixture: {e}"),
        }
        assert!(directories(&link.join("nested")).is_err());
        assert!(load_patch(&link.join("nested/input.patch")).is_err());
    }
}
