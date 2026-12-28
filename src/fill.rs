//! The file a clean fills free space with. It is a new file that the operating system disposes of, so a clean never
//! has to remove anything it finds.
//!
//! Linux makes it with no name. Windows deletes it when it is closed, and until then it sits in a folder held open,
//! so nothing can move it away. macOS, and Linux filesystems without nameless files, offer neither: there the new
//! file's name is removed before anything is written to it.

use std::fs::File;
use std::io;

pub(crate) use os::Fill;

/// The folder the fill goes in on Windows. Earlier versions used it on every system.
pub(crate) const FILL_DIR: &str = ".secure-delete-clean-tmp";

/// A file name nothing else has.
fn new_name() -> io::Result<String> {
    let id = crate::crypto::random_bytes::<16>().map_err(io::Error::other)?;
    Ok(format!(".secure-delete-fill-{:032x}", u128::from_ne_bytes(id)))
}

/// Flush the fill out of memory. On macOS std asks for F_FULLFSYNC, which not every volume takes.
#[cfg(target_os = "macos")]
pub(crate) fn flush_to_disk(f: &File) -> io::Result<()> {
    or_plain_fsync(f.sync_all(), || os::fsync(f))
}

/// Flush the fill out of memory.
#[cfg(not(target_os = "macos"))]
pub(crate) fn flush_to_disk(f: &File) -> io::Result<()> {
    f.sync_all()
}

// The errors taken to mean that a volume does not take the request: EINVAL, ENOTTY, ENOTSUP, EOPNOTSUPP.
#[cfg(any(target_os = "macos", test))]
const NOT_TAKEN: [i32; 4] = [22, 25, 45, 102];
#[cfg(target_os = "macos")]
const _: () = assert!(matches!(NOT_TAKEN, [libc::EINVAL, libc::ENOTTY, libc::ENOTSUP, libc::EOPNOTSUPP]));

/// The full flush's result, or a plain fsync's where the volume does not take the full flush. Any other failure
/// stands.
#[cfg(any(target_os = "macos", test))]
fn or_plain_fsync(full: io::Result<()>, plain: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    match full.as_ref().err().and_then(io::Error::raw_os_error) {
        Some(number) if NOT_TAKEN.contains(&number) => plain(),
        _ => full,
    }
}

#[cfg(unix)]
mod os {
    use super::new_name;
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    pub(crate) struct Fill {
        pub(crate) file: File,
    }

    impl Fill {
        /// Make a new, empty file on the volume that holds `dir`, with no name left on it.
        pub(crate) fn create(dir: &Path) -> io::Result<Fill> {
            #[cfg(target_os = "linux")]
            {
                // O_EXCL: the file can never be given a name afterwards.
                let flags = libc::O_TMPFILE | libc::O_EXCL;
                match OpenOptions::new().write(true).mode(0o600).custom_flags(flags).open(dir) {
                    // This filesystem (FAT and exFAT among them) or this kernel has no nameless files.
                    Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EISDIR)) => {}
                    made => return Ok(Fill { file: made? }),
                }
            }
            Ok(Fill { file: unnamed_at(&dir.join(new_name()?))? })
        }

        /// Closing the file is what frees it.
        pub(crate) fn finish(self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Make `path`, which must not exist, and remove that name before anything is written.
    pub(super) fn unnamed_at(path: &Path) -> io::Result<File> {
        let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        fs::remove_file(path).map_err(|e| {
            io::Error::new(e.kind(), format!("{} is empty and could not be removed: {e}", path.display()))
        })?;
        Ok(file)
    }

    /// A plain fsync, which does not ask the drive to write out its cache.
    #[cfg(target_os = "macos")]
    pub(super) fn fsync(f: &File) -> io::Result<()> {
        use std::os::unix::io::AsRawFd;
        loop {
            // SAFETY: the descriptor stays open while `f` is borrowed.
            if unsafe { libc::fsync(f.as_raw_fd()) } == 0 {
                return Ok(());
            }
            let why = io::Error::last_os_error();
            if why.kind() != io::ErrorKind::Interrupted {
                return Err(why);
            }
        }
    }
}

#[cfg(windows)]
mod os {
    use super::{new_name, FILL_DIR};
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, RawHandle};
    use std::path::{Path, PathBuf};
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

    pub(crate) struct Fill {
        pub(crate) file: File,
        folder: File,
        path: PathBuf,
        name: String,
    }

    impl Fill {
        /// Make a new, empty file in the fill folder under `dir`, to be deleted when it is closed.
        pub(crate) fn create(dir: &Path) -> io::Result<Fill> {
            let path = dir.join(FILL_DIR);
            match fs::create_dir(&path) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {} // one already there is used as it is; nothing in it is opened or removed
            }
            let folder = hold(&path)?; // refuses a link or a file
            let name = new_name()?;
            match new_file(&path.join(&name)) {
                Ok(file) => Ok(Fill { file, folder, path, name }),
                Err(e) => {
                    let _ = delete_when_closed(&folder); // Windows refuses unless it is empty
                    Err(e)
                }
            }
        }

        /// Close the file, which deletes it, then delete the folder if nothing else is in it.
        pub(crate) fn finish(self) -> io::Result<()> {
            drop(self.file);
            for _ in 0..50 {
                // A folder with other things in it stays, which is fine once the fill is gone.
                if delete_when_closed(&self.folder).is_ok() || !listed(&self.path, &self.name) {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(100)); // a virus scanner, say, still has the fill open
            }
            Err(io::Error::other(format!(
                "{} is still open in another program. Windows removes it when that program closes it",
                self.path.join(&self.name).display()
            )))
        }
    }

    /// Open the folder at `path` so that it cannot be moved or deleted by anyone else until it is closed.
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

    /// Mark the open folder to be deleted when it is closed. Windows refuses if it is not empty.
    pub(super) fn delete_when_closed(folder: &File) -> io::Result<()> {
        let yes: u8 = 1; // FILE_DISPOSITION_INFO is one BOOLEAN
        // SAFETY: the handle stays open for the call, and `info` points at the one byte `size` names.
        if unsafe { SetFileInformationByHandle(folder.as_raw_handle(), FILE_DISPOSITION_INFO, &yes, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Make `path`, which must not exist. Windows deletes it when the handle closes, a killed run included.
    pub(super) fn new_file(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | DELETE)
            .share_mode(SHARE_READ_AND_WRITE)
            .custom_flags(DELETE_ON_CLOSE)
            .open(path)
    }

    /// Whether `name` is still in the folder at `path`. A folder that cannot be read counts as still holding it.
    fn listed(path: &Path, name: &str) -> bool {
        match fs::read_dir(path) {
            Ok(names) => names.flatten().any(|n| n.file_name() == *name),
            Err(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::os;
    #[cfg(windows)]
    use super::os::new_file as make;
    #[cfg(unix)]
    use super::os::unnamed_at as make;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sdmade-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A junction, which unlike a symlink needs no special rights on Windows.
    #[cfg(windows)]
    fn junction(target: &Path, link: &Path) {
        let mut cmd = std::process::Command::new("cmd");
        let made = cmd.args(["/C", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
        assert!(made.status.success(), "mklink /J: {}", String::from_utf8_lossy(&made.stderr));
    }

    fn os_error(number: i32) -> std::io::Result<()> {
        Err(std::io::Error::from_raw_os_error(number))
    }

    #[test]
    fn only_a_flush_the_volume_does_not_take_falls_back_to_fsync() {
        // macOS numbers: EINVAL, ENOTTY, ENOTSUP, EOPNOTSUPP.
        for refused in [22, 25, 45, 102] {
            let mut asked = false;
            let got = super::or_plain_fsync(os_error(refused), || {
                asked = true;
                Ok(())
            });
            assert!(got.is_ok() && asked, "errno {refused}: {got:?}");
        }
        // EIO, ENOSPC, EBADF, EDQUOT and an error with no number all stand.
        let unnumbered = Err(std::io::Error::other("no number"));
        for full in [os_error(5), os_error(28), os_error(9), os_error(69), unnumbered] {
            let why = full.as_ref().unwrap_err().to_string();
            let got = super::or_plain_fsync(full, || panic!("{why} is not a reason to fall back"));
            assert_eq!(got.unwrap_err().to_string(), why);
        }
        super::or_plain_fsync(Ok(()), || panic!("the full flush worked")).unwrap();
    }

    #[test]
    fn a_fsync_that_fails_too_is_reported() {
        let got = super::or_plain_fsync(os_error(45), || os_error(5));
        assert_eq!(got.unwrap_err().raw_os_error(), Some(5));
    }

    #[test]
    fn never_made_over_anything() {
        let dir = scratch("over");
        let theirs = dir.join("theirs");
        fs::write(&theirs, b"their data").unwrap();
        fs::write(dir.join("planted"), b"their data").unwrap();
        fs::hard_link(&theirs, dir.join("hard-link")).unwrap();
        fs::create_dir(dir.join("folder")).unwrap();
        let mut names: Vec<PathBuf> = vec![dir.join("planted"), dir.join("hard-link"), dir.join("folder")];
        // Links to something, and to nothing.
        #[cfg(unix)]
        for (name, target) in [("link", "theirs"), ("dangling", "nowhere")] {
            std::os::unix::fs::symlink(dir.join(target), dir.join(name)).unwrap();
            names.push(dir.join(name));
        }
        #[cfg(windows)]
        {
            for (name, target) in [("junction", "folder"), ("dangling-junction", "nowhere")] {
                junction(&dir.join(target), &dir.join(name));
                names.push(dir.join(name));
            }
            for (name, target) in [("link", "theirs"), ("dangling", "nowhere")] {
                match std::os::windows::fs::symlink_file(dir.join(target), dir.join(name)) {
                    Ok(()) => names.push(dir.join(name)),
                    // Windows lets only some accounts make a file symlink.
                    Err(e) => eprintln!("skipped: this account cannot make a file symlink ({e})"),
                }
            }
        }
        for name in &names {
            assert!(make(name).is_err(), "made over {}", name.display());
            assert!(fs::symlink_metadata(name).is_ok(), "removed {}", name.display());
        }
        assert_eq!(fs::read(&theirs).unwrap(), b"their data");
        assert_eq!(fs::read(dir.join("planted")).unwrap(), b"their data");
        assert!(!dir.join("nowhere").exists(), "a dangling link was followed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unnamed_at_leaves_no_name() {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        let dir = scratch("unnamed");
        let path: &Path = &dir.join("new");
        let mut file = make(path).unwrap();
        assert!(fs::symlink_metadata(path).is_err(), "the name is still there");
        let made = file.metadata().unwrap();
        assert_eq!((made.nlink(), made.mode() & 0o777), (0, 0o600));
        file.write_all(b"fill").unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_held_folder_cannot_be_moved_or_removed() {
        let root = scratch("held");
        let path = root.join("outer").join("folder");
        fs::create_dir_all(&path).unwrap();
        let held = os::hold(&path).unwrap();
        assert!(fs::rename(&path, root.join("aside")).is_err(), "moved");
        assert!(fs::remove_dir(&path).is_err(), "removed by path");
        assert!(fs::rename(root.join("outer"), root.join("aside")).is_err(), "moved with its parent");
        os::delete_when_closed(&held).unwrap();
        drop(held);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn a_link_or_a_file_is_not_held() {
        let root = scratch("unheld");
        fs::create_dir(root.join("theirs")).unwrap();
        junction(&root.join("theirs"), &root.join("link"));
        fs::write(root.join("file"), b"their data").unwrap();
        assert!(os::hold(&root.join("link")).is_err());
        assert!(os::hold(&root.join("file")).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
