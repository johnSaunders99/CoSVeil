//! Read-only metadata of an already-open Windows file.
use std::{ffi::c_void, fs::File, io, os::windows::io::AsRawHandle};

pub(crate) fn open_attributes(path: &std::path::Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_READ_ATTRIBUTES; BACKUP_SEMANTICS (directories) + OPEN_REPARSE_POINT.
    File::options()
        .access_mode(0x80)
        .custom_flags(0x02000000 | 0x00200000)
        .open(path)
}

pub(crate) fn identity(f: &File) -> io::Result<(u64, [u8; 16])> {
    #[repr(C)]
    #[derive(Default)]
    struct Id {
        volume: u64,
        file: [u8; 16],
    }
    let mut id = Id::default();
    // SAFETY: FileIdInfo (18) writes FILE_ID_INFO; f lives through the call.
    unsafe {
        query(f, 18, &mut id)?;
    }
    Ok((id.volume, id.file))
}

#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandleEx(h: *mut c_void, class: i32, buf: *mut c_void, size: u32)
        -> i32;
}

/// Caller must pair the information class with its corresponding repr(C) buffer.
unsafe fn query<T>(f: &File, class: i32, buffer: &mut T) -> io::Result<()> {
    let ok = GetFileInformationByHandleEx(
        f.as_raw_handle().cast(),
        class,
        (buffer as *mut T).cast(),
        std::mem::size_of::<T>() as u32,
    );
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(crate) fn link_count(f: &File) -> io::Result<u64> {
    #[repr(C)]
    #[derive(Default)]
    struct Standard {
        allocation: i64,
        size: i64,
        links: u32,
        delete_pending: u8,
        directory: u8,
    }
    let mut info = Standard::default();
    // SAFETY: FileStandardInfo (1) writes FILE_STANDARD_INFO; f lives through the call.
    unsafe {
        query(f, 1, &mut info)?;
    }
    Ok(u64::from(info.links))
}
