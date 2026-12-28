//! Checks that need a real Mac: the public functions against its own volumes, `df` and `diskutil`. Nothing is
//! written and no clean is run.
#![cfg(target_os = "macos")]
use secure_delete::{freespace, status};
use std::path::Path;
use std::process::Command;

fn run(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn other_volumes_of_the_startup_container_are_the_startup_disk() {
    // Besides / and Data, macOS mounts more volumes from the same container. These two are among them.
    let found: Vec<&Path> =
        ["/System/Volumes/VM", "/System/Volumes/Preboot"].iter().map(Path::new).filter(|p| p.is_dir()).collect();
    assert!(!found.is_empty(), "neither volume is there to test with");
    for path in found {
        assert!(freespace::is_system_volume(path), "{}", path.display());
    }
    let home = std::env::var("HOME").unwrap();
    assert!(freespace::is_system_volume(Path::new(&home)), "{home}");
}

#[test]
fn free_space_is_read_from_the_df_on_this_mac() {
    let (free, margin, budget) = freespace::plan(&std::env::temp_dir(), None, Some(0)).unwrap();
    assert!(free > 0 && margin >= 1 << 30, "free {free}, margin {margin}");
    assert_eq!(budget, 0);
}

#[test]
fn diskutil_takes_the_node_df_names_and_says_whether_it_is_solid_state() {
    let table = run("df", &["-k", "-P", "/"]);
    let source = table.lines().nth(1).and_then(|row| row.split_whitespace().next()).unwrap_or_default();
    let node = source.rsplit('@').next().unwrap_or_default();
    assert!(node.starts_with("/dev/disk"), "{table}");
    let info = run("/usr/sbin/diskutil", &["info", node]);
    assert!(info.lines().any(|line| line.trim().starts_with("Solid State:")), "{info}");
}

#[test]
fn status_does_not_say_that_clean_trims() {
    let report = status::status(&std::env::temp_dir());
    assert_eq!(report.trim, "unknown");
    assert!(!report.advice.iter().any(|line| line.contains("issues TRIM")), "{:?}", report.advice);
}
