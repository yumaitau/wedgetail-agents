//! What an open handle says about its file: its identity (volume serial and file index), for
//! rotation detection, and where it is.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    VOLUME_NAME_DOS,
};

pub fn file_id(file: &File) -> io::Result<(u64, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` owns an open handle for the duration of the call, and `info` is a valid,
    // writable BY_HANDLE_FILE_INFORMATION the call fills in.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(io::Error::other)?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((u64::from(info.dwVolumeSerialNumber), index))
}

/// The path of an open file with no links in it, in the form `std::fs::canonicalize` gives.
pub fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `file` owns an open handle for the duration of the call, and `buf` is writable
        // for its whole length, which is the size the call is given.
        let len = unsafe {
            GetFinalPathNameByHandleW(HANDLE(file.as_raw_handle()), &mut buf, VOLUME_NAME_DOS)
        } as usize;
        match len {
            0 => return Err(io::Error::last_os_error()),
            // Too small: this is the size it takes.
            len if len > buf.len() => buf.resize(len, 0),
            len => return Ok(OsString::from_wide(&buf[..len]).into()),
        }
    }
}
