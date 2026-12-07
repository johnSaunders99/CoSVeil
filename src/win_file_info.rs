//! MSRV-compatible, read-only NTFS metadata used at the two write boundaries.
use std::io;
use std::path::Path;

pub(crate) mod handle;
use handle::open_attributes;

pub(crate) fn file_id(path: &Path) -> io::Result<String> {
    let (volume, file) = handle::identity(&open_attributes(path)?)?;
    Ok(format!("win:{}:{}", volume, hex::encode(file)))
}

pub(crate) fn link_count(path: &Path) -> io::Result<u64> {
    handle::link_count(&open_attributes(path)?)
}
