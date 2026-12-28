//! The macOS side of the free-space clean. The commands and the device lookup are passed in, so the rules here
//! are tested on any system.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use anyhow::Result;
use std::path::Path;

/// One row of `df -k -P`.
struct Mount {
    source: String, // a device node, or the server path of a share
    free: u64,
    total: u64,
}

/// `df -k -P` prints name, total, used, available, capacity and mount point, in 1024-byte blocks. A name can
/// hold spaces, so the figures are found by the `%` that follows them.
fn parse_df(out: &str) -> Option<Mount> {
    let row: Vec<&str> = out.lines().nth(1)?.split_whitespace().collect();
    let at = row.windows(4).position(|w| w[..3].iter().all(|n| n.parse::<u64>().is_ok()) && w[3].ends_with('%'))?;
    let total = row[at].parse::<u64>().ok()?.checked_mul(1024)?;
    let free = row[at + 2].parse::<u64>().ok()?.checked_mul(1024)?;
    (total > 0).then(|| Mount { source: row[..at].join(" "), free, total })
}

fn mount_of(path: &Path, run: impl Fn(&str, &[&str]) -> String) -> Option<Mount> {
    parse_df(&run("df", &["-k", "-P", &path.to_string_lossy()]))
}

/// (free_bytes, total_bytes) for the volume that holds `path`. macOS ships BSD `df`, which has neither `-B` nor
/// `--output`.
pub fn space(path: &Path, run: impl Fn(&str, &[&str]) -> String) -> Result<(u64, u64)> {
    mount_of(path, run)
        .map(|m| (m.free, m.total))
        .ok_or_else(|| anyhow::anyhow!("could not read disk free space for {}", path.display()))
}

/// The number of the disk behind a `df` name: `/dev/disk3s5` is on disk 3. The volumes of an APFS container are
/// slices of one disk and share its free space. A snapshot mount is named `name@/dev/disk3s5`.
fn disk_of(source: &str) -> Option<&str> {
    let unit = source.rsplit('@').next()?.strip_prefix("/dev/disk")?;
    let end = unit.find(|c: char| !c.is_ascii_digit()).unwrap_or(unit.len());
    (end > 0).then(|| &unit[..end])
}

/// True if `path` is on the startup disk. Since Catalina, `/` is a read-only system volume and user files sit on
/// a Data volume, and any volume added to that APFS container shares the same free space. Conservative:
/// unknown -> true.
pub fn is_system(
    path: &Path,
    dev_of: impl Fn(&Path) -> Option<u64>,
    run: impl Fn(&str, &[&str]) -> String,
) -> bool {
    let (Some(dev), Some(root)) = (dev_of(path), dev_of(Path::new("/"))) else {
        return true;
    };
    if dev == root || dev_of(Path::new("/System/Volumes/Data")) == Some(dev) {
        return true;
    }
    let (Some(here), Some(startup)) = (mount_of(path, &run), mount_of(Path::new("/"), &run)) else {
        return true;
    };
    match disk_of(&startup.source) {
        Some(disk) => disk_of(&here.source) == Some(disk),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Path, device number, `df` name and mount point. `/Volumes/Projects` is a volume added to the startup
    /// disk's APFS container, so it is a slice of the same disk as `/`.
    const VOLUMES: [(&str, u64, &str, &str); 9] = [
        ("/", 1, "/dev/disk3s1s1", "/"),
        ("/System/Volumes/Data", 2, "/dev/disk3s5", "/System/Volumes/Data"),
        ("/Users/me/old", 2, "/dev/disk3s5", "/System/Volumes/Data"),
        ("/Volumes/Projects/old", 3, "/dev/disk3s7", "/Volumes/Projects"),
        ("/Volumes/Backup/old", 4, "com.apple.TimeMachine.local@/dev/disk3s5", "/Volumes/Backup"),
        ("/Volumes/Spare/old", 5, "/dev/disk5s1", "/Volumes/Spare"),
        ("/Volumes/Tenth/old", 6, "/dev/disk30s1", "/Volumes/Tenth"),
        ("/Volumes/share/old", 7, "//me@server/share", "/Volumes/share"),
        ("/Volumes/My Share/old", 8, "//me@server/My Share", "/Volumes/My Share"),
    ];

    fn dev_of(path: &Path) -> Option<u64> {
        VOLUMES.iter().find(|v| Path::new(v.0) == path).map(|v| v.1)
    }

    /// Stands in for the BSD `df` that macOS ships. It takes `-k` and `-P`; given any other option it prints
    /// usage on stderr and leaves stdout empty.
    fn df(cmd: &str, args: &[&str]) -> String {
        assert_eq!(cmd, "df");
        let (flags, paths): (Vec<&str>, Vec<&str>) = args.iter().copied().partition(|a| a.starts_with('-'));
        let known = flags.iter().all(|f| f[1..].chars().all(|c| c == 'k' || c == 'P'));
        let posix_kib = flags.iter().any(|f| f.contains('k')) && flags.iter().any(|f| f.contains('P'));
        assert_eq!(paths.len(), 1, "one path: {args:?}");
        match VOLUMES.iter().find(|v| v.0 == paths[0]) {
            Some((_, _, name, mount)) if known && posix_kib => format!(
                "Filesystem   1024-blocks      Used Available Capacity  Mounted on\n\
                 {name}   482797652 301234567 159876543    66%    {mount}\n"
            ),
            _ => String::new(),
        }
    }

    fn system(path: &str) -> bool {
        is_system(Path::new(path), dev_of, df)
    }

    #[test]
    fn free_space_is_read_from_bsd_df() {
        let want = (159_876_543 * 1024, 482_797_652 * 1024);
        for path in ["/Users/me/old", "/Volumes/My Share/old"] {
            assert_eq!(space(Path::new(path), df).unwrap(), want, "{path}");
        }
    }

    #[test]
    fn free_space_that_cannot_be_read_is_an_error() {
        // Nothing on stdout (df failed), and the zero row df prints for an automount point.
        for out in [
            "",
            "Filesystem    1024-blocks Used Available Capacity  Mounted on\n\
             map auto_home           0    0         0   100%    /System/Volumes/Data/home\n",
        ] {
            let got = space(Path::new("/home"), |_, _| out.to_string());
            let err = got.unwrap_err().to_string();
            assert!(err.contains("could not read disk free space"), "{out:?} -> {err}");
        }
    }

    #[test]
    fn the_root_and_data_volumes_are_the_startup_disk() {
        assert!(system("/"));
        assert!(system("/Users/me/old"));
        assert!(system("/gone"));
    }

    #[test]
    fn another_volume_in_the_startup_container_is_the_startup_disk() {
        assert!(system("/Volumes/Projects/old"));
        assert!(system("/Volumes/Backup/old"));
    }

    #[test]
    fn a_volume_on_another_disk_is_not() {
        assert!(!system("/Volumes/Spare/old"));
        assert!(!system("/Volumes/Tenth/old"));
        assert!(!system("/Volumes/share/old"));
    }

    #[test]
    fn a_disk_df_cannot_name_counts_as_the_startup_disk() {
        for unread in ["/", "/Volumes/Spare/old"] {
            let run = |cmd: &str, args: &[&str]| if args.contains(&unread) { String::new() } else { df(cmd, args) };
            assert!(is_system(Path::new("/Volumes/Spare/old"), dev_of, run), "df says nothing about {unread}");
        }
    }
}
