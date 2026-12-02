//! MSRV-compatible, read-only NTFS metadata used at the two write boundaries.
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;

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

fn open_attributes(path: &Path) -> io::Result<File> {
    // FILE_READ_ATTRIBUTES; BACKUP_SEMANTICS (directories) + OPEN_REPARSE_POINT.
    OpenOptions::new()
        .access_mode(0x80)
        .custom_flags(0x02000000 | 0x00200000)
        .open(path)
}

pub(crate) fn file_id(path: &Path) -> io::Result<String> {
    #[repr(C)]
    struct Id {
        volume: u64,
        file: [u8; 16],
    }
    let f = open_attributes(path)?;
    let mut id = Id {
        volume: 0,
        file: [0; 16],
    };
    // SAFETY: FileIdInfo (18) writes FILE_ID_INFO; f lives through the call.
    unsafe {
        query(&f, 18, &mut id)?;
    }
    Ok(format!("win:{}:{}", id.volume, hex::encode(id.file)))
}

pub(crate) fn link_count(path: &Path) -> io::Result<u64> {
    #[repr(C)]
    #[derive(Default)]
    struct Standard {
        allocation: i64,
        size: i64,
        links: u32,
        delete_pending: u8,
        directory: u8,
    }
    let f = open_attributes(path)?;
    let mut info = Standard::default();
    // SAFETY: FileStandardInfo (1) writes FILE_STANDARD_INFO; f lives through the call.
    unsafe {
        query(&f, 1, &mut info)?;
    }
    Ok(u64::from(info.links))
}
