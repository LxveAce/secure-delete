//! The fill folder, held open while a clean uses it. Nothing in it but the fill is ever removed, the folder goes
//! only when it is empty, and another folder put at its path is left as it is.
//!
//! Windows will not move or delete a folder that is open without delete sharing, and it takes the delete on that
//! open handle. Unix works through the folder's descriptor with `openat` and `unlinkat`, whatever has since been
//! put at the folder's path.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// The one file a clean writes in its fill folder.
pub(crate) const FILL_FILE: &str = "fill.bin";

pub(crate) struct Folder {
    handle: File,
    path: PathBuf,
}

impl Folder {
    /// Open the folder at `path`. A link, or anything else that is not a folder, is an error.
    pub(crate) fn hold(path: &Path) -> io::Result<Folder> {
        Ok(Folder { handle: os::hold(path)?, path: path.to_path_buf() })
    }

    /// Make the fill file. Never opens what is already there.
    pub(crate) fn create_fill(&self) -> io::Result<File> {
        os::create_fill(&self.handle, &self.path)
    }

    /// Close the fill this run made, and remove it.
    pub(crate) fn remove_fill(&self, fill: File) -> io::Result<()> {
        os::remove_fill(&self.handle, fill)
    }

    /// Remove the fill an earlier run left, if there is one and it is a plain file.
    pub(crate) fn remove_leftover(&self) -> io::Result<()> {
        os::remove_leftover(&self.handle, &self.path)
    }

    /// Remove the folder, only if it is empty.
    pub(crate) fn remove(self) -> io::Result<()> {
        os::remove(self.handle, &self.path)
    }
}

#[cfg(windows)]
mod os {
    use super::FILL_FILE;
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, RawHandle};
    use std::path::Path;
    use std::thread;
    use std::time::Duration;

    // Values from the Windows headers.
    const DELETE: u32 = 0x0001_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const SHARE_READ_AND_WRITE: u32 = 0x1 | 0x2; // and not delete
    const BACKUP_SEMANTICS: u32 = 0x0200_0000; // needed to open a folder
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000; // open a link itself, not what it points at
    const DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const FILE_DISPOSITION_INFO: i32 = 4;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetFileInformationByHandle(file: RawHandle, class: i32, info: *const u8, size: u32) -> i32;
    }

    pub(super) fn hold(path: &Path) -> io::Result<File> {
        let folder = OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .share_mode(SHARE_READ_AND_WRITE)
            .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
            .open(path)?;
        if !folder.metadata()?.is_dir() {
            return Err(io::Error::other("it is a link or a file, not a folder"));
        }
        Ok(folder)
    }

    /// Windows deletes this file when its handle closes, a killed run included.
    pub(super) fn create_fill(_folder: &File, path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | DELETE)
            .share_mode(SHARE_READ_AND_WRITE)
            .custom_flags(DELETE_ON_CLOSE)
            .open(path.join(FILL_FILE))
    }

    pub(super) fn remove_fill(_folder: &File, fill: File) -> io::Result<()> {
        drop(fill); // closing it removes it: see create_fill
        Ok(())
    }

    pub(super) fn remove_leftover(_folder: &File, path: &Path) -> io::Result<()> {
        let fill = path.join(FILL_FILE); // the held folder cannot be moved, so this path is inside it
        match fs::symlink_metadata(&fill) {
            Ok(found) if found.is_file() => fs::remove_file(&fill),
            Ok(_) => Err(io::Error::other("it is not a plain file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub(super) fn remove(folder: File, path: &Path) -> io::Result<()> {
        // A program that still has the fill open, a virus scanner say, keeps it in the folder until it lets go.
        for _ in 0..50 {
            match delete_when_closed(&folder) {
                Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty && only_the_fill(path) => {
                    thread::sleep(Duration::from_millis(100));
                }
                done => return done,
            }
        }
        delete_when_closed(&folder)
    }

    /// Mark the open folder to be deleted when it is closed. Windows refuses if it is not empty.
    fn delete_when_closed(folder: &File) -> io::Result<()> {
        let yes: u8 = 1; // FILE_DISPOSITION_INFO is one BOOLEAN
        // SAFETY: the handle stays open for the call, and `info` points at the one byte `size` names.
        if unsafe { SetFileInformationByHandle(folder.as_raw_handle(), FILE_DISPOSITION_INFO, &yes, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn only_the_fill(path: &Path) -> bool {
        fs::read_dir(path).is_ok_and(|mut names| names.all(|n| n.is_ok_and(|n| n.file_name() == FILL_FILE)))
    }
}

#[cfg(unix)]
mod os {
    use std::ffi::CStr;
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::path::Path;

    const NAME: &CStr = c"fill.bin"; // FILL_FILE, for the calls below

    pub(super) fn hold(path: &Path) -> io::Result<File> {
        OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)
    }

    pub(super) fn create_fill(folder: &File, _path: &Path) -> io::Result<File> {
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mode: libc::c_uint = 0o600;
        // SAFETY: `folder` is an open descriptor and NAME is NUL-terminated.
        let fd = unsafe { libc::openat(folder.as_raw_fd(), NAME.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat just made this descriptor, and nothing else owns it.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub(super) fn remove_fill(folder: &File, fill: File) -> io::Result<()> {
        let made = fill.metadata()?;
        match entry(folder)? {
            Some((dev, ino, true)) if (dev, ino) == (made.dev(), made.ino()) => unlink(folder),
            // Gone, or the name now belongs to something else. Leave that; removing the folder will say so.
            _ => Ok(()),
        }
    }

    pub(super) fn remove_leftover(folder: &File, _path: &Path) -> io::Result<()> {
        match entry(folder)? {
            None => Ok(()),
            Some((_, _, true)) => unlink(folder),
            Some(_) => Err(io::Error::other("it is not a plain file")),
        }
    }

    pub(super) fn remove(folder: File, path: &Path) -> io::Result<()> {
        // No call removes a folder by its descriptor, so first make sure the path still names the one held.
        let (held, there) = (folder.metadata()?, fs::symlink_metadata(path)?);
        if (held.dev(), held.ino()) != (there.dev(), there.ino()) {
            return Err(io::Error::other("the folder at that path is not the one this run used"));
        }
        fs::remove_dir(path)
    }

    /// (device, inode, is a plain file) of `fill.bin` in the held folder, or None if there is none.
    fn entry(folder: &File) -> io::Result<Option<(u64, u64, bool)>> {
        let mut found = MaybeUninit::<libc::stat>::uninit();
        let at = folder.as_raw_fd();
        // SAFETY: `at` is open, NAME is NUL-terminated and `found` has room for the one `stat` written.
        if unsafe { libc::fstatat(at, NAME.as_ptr(), found.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::NotFound { Ok(None) } else { Err(e) };
        }
        // SAFETY: fstatat succeeded, so it filled `found` in.
        let found = unsafe { found.assume_init() };
        // The casts match the ones std makes for `MetadataExt`; the field types differ between systems.
        #[allow(clippy::unnecessary_cast)]
        let (dev, ino) = (found.st_dev as u64, found.st_ino as u64);
        Ok(Some((dev, ino, found.st_mode & libc::S_IFMT == libc::S_IFREG)))
    }

    fn unlink(folder: &File) -> io::Result<()> {
        // SAFETY: `folder` is an open descriptor and NAME is NUL-terminated.
        if unsafe { libc::unlinkat(folder.as_raw_fd(), NAME.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_held_folder_cannot_be_moved_or_removed() {
        let root = std::env::temp_dir().join(format!("sdheld-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let path = root.join("outer").join("folder");
        fs::create_dir_all(&path).unwrap();
        let held = Folder::hold(&path).unwrap();
        assert!(fs::rename(&path, root.join("aside")).is_err(), "moved");
        assert!(fs::remove_dir(&path).is_err(), "removed by path");
        assert!(fs::rename(root.join("outer"), root.join("aside")).is_err(), "moved with its parent");
        held.remove().unwrap();
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
