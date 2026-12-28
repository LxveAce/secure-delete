//! Free-space clean — the quiet workhorse.
//!
//! It fills a volume's unallocated space with random data, then deletes the fill. That **completes the
//! true deletion** of anything already unlinked: on an HDD the freed blocks are overwritten; on an SSD,
//! deleting the fill hands those blocks back to the controller (TRIM) to be erased. No delete-interception,
//! no kernel hooks — it just runs at install (one big pass) and then quietly on a schedule.
//!
//! A dynamic safety margin (>= max(1 GiB, 10% of the volume)) is always kept, and the system/boot volume
//! is refused unless explicitly allowed. Disk-space figures are read by shelling out (no native FFI), which
//! keeps the build toolchain-light.
use crate::crypto::random_bytes;
use anyhow::{bail, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;

const GIB: u64 = 1 << 30;
const STEP: usize = 64 * 1024 * 1024; // 64 MiB per write
/// The folder a clean writes its fill into, at the top of the folder being cleaned.
pub const FILL_DIR: &str = ".secure-delete-clean-tmp";

pub struct CleanReport {
    pub written_bytes: u64,
    pub free_before: u64,
    pub margin: u64,
}

fn run(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// (free_bytes, total_bytes) for the volume that holds `path`.
#[cfg(windows)]
fn space(path: &Path) -> Result<(u64, u64)> {
    let p = path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$d=(Get-Item -LiteralPath '{p}').PSDrive; Write-Output ('F='+$d.Free); Write-Output ('U='+$d.Used)"
    );
    let out = run("powershell", &["-NoProfile", "-NonInteractive", "-Command", &script]);
    let (mut free, mut used) = (0u64, 0u64);
    for line in out.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("F=") {
            free = v.trim().parse().unwrap_or(0);
        }
        if let Some(v) = l.strip_prefix("U=") {
            used = v.trim().parse().unwrap_or(0);
        }
    }
    if free == 0 && used == 0 {
        bail!("could not read disk free space for {}", path.display());
    }
    Ok((free, free + used))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn space(path: &Path) -> Result<(u64, u64)> {
    let out = run("df", &["-B1", "--output=avail,size", &path.to_string_lossy()]);
    let line = out.lines().nth(1).unwrap_or("");
    let mut it = line.split_whitespace();
    let avail: u64 = it.next().unwrap_or("0").parse().unwrap_or(0);
    let total: u64 = it.next().unwrap_or("0").parse().unwrap_or(0);
    if total == 0 {
        bail!("could not read disk free space for {}", path.display());
    }
    Ok((avail, total))
}

/// Free and total bytes from `df -k -P`: name, total, used, available, capacity, in 1024-byte blocks. A name
/// can hold spaces, so the figures are found by the `%` that follows them. Available goes below zero on a
/// volume filled past its reserve.
#[cfg(any(target_os = "macos", test))]
fn parse_bsd_df(out: &str) -> Option<(u64, u64)> {
    let row: Vec<&str> = out.lines().nth(1)?.split_whitespace().collect();
    let figures = row.windows(4).find(|w| {
        w[0].parse::<u64>().is_ok() && w[1].parse::<u64>().is_ok() && w[2].parse::<i64>().is_ok() && w[3].ends_with('%')
    })?;
    let total = figures[0].parse::<u64>().ok()?.checked_mul(1024)?;
    let avail = (figures[2].parse::<i64>().ok()?.max(0) as u64).checked_mul(1024)?;
    (total > 0).then_some((avail, total))
}

/// macOS ships BSD `df`, which has neither `-B` nor `--output`.
#[cfg(any(target_os = "macos", test))]
fn space_mac(path: &Path, run: impl Fn(&str, &[&str]) -> String) -> Result<(u64, u64)> {
    let out = run("df", &["-k", "-P", &path.to_string_lossy()]);
    parse_bsd_df(&out).ok_or_else(|| anyhow::anyhow!("could not read disk free space for {}", path.display()))
}

#[cfg(target_os = "macos")]
fn space(path: &Path) -> Result<(u64, u64)> {
    space_mac(path, run)
}

/// Since Catalina, `/` is a read-only system volume and user files sit on a Data volume that shares its space,
/// so either one counts. Conservative: unknown -> true.
#[cfg(any(target_os = "macos", test))]
fn is_system_mac(path: &Path, dev_of: impl Fn(&Path) -> Option<u64>) -> bool {
    let (Some(dev), Some(root)) = (dev_of(path), dev_of(Path::new("/"))) else {
        return true;
    };
    dev == root || dev_of(Path::new("/System/Volumes/Data")) == Some(dev)
}

/// True if `path` lives on the OS/boot volume. Conservative: unknown -> true.
pub fn is_system_volume(path: &Path) -> bool {
    #[cfg(windows)]
    {
        let sysdrive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()).to_uppercase();
        match path.canonicalize().ok().and_then(|p| p.to_str().map(str::to_string)) {
            Some(s) => {
                let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_uppercase();
                s.starts_with(&sysdrive)
            }
            None => true,
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        is_system_mac(path, |p| fs::metadata(p).ok().map(|m| m.dev()))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(path), fs::metadata("/")) {
            (Ok(a), Ok(b)) => a.dev() == b.dev(),
            _ => true,
        }
    }
}

/// Compute the plan (free, margin, budget) without writing anything.
pub fn plan(dir: &Path, margin_bytes: Option<u64>, max_bytes: Option<u64>) -> Result<(u64, u64, u64)> {
    if !dir.is_dir() {
        bail!("not a directory: {}", dir.display());
    }
    let (free, total) = space(dir)?;
    Ok(budget_for(free, total, margin_bytes, max_bytes, is_system_volume(dir)))
}

fn budget_for(free: u64, total: u64, margin_bytes: Option<u64>, max_bytes: Option<u64>, system: bool) -> (u64, u64, u64) {
    let dyn_margin = (total / 10).max(GIB);
    let margin = margin_bytes.map(|m| m.max(if system { dyn_margin } else { 0 })).unwrap_or(dyn_margin);
    let mut budget = free.saturating_sub(margin);
    if let Some(m) = max_bytes {
        budget = budget.min(m);
    }
    (free, margin, budget)
}

/// Wipe unallocated space on `dir`'s volume by filling it (leaving a margin) then removing the fill.
pub fn clean_free_space(
    dir: &Path,
    margin_bytes: Option<u64>,
    max_bytes: Option<u64>,
    allow_system: bool,
) -> Result<CleanReport> {
    if !dir.is_dir() {
        bail!("not a directory: {}", dir.display());
    }
    let system = is_system_volume(dir);
    if system && !allow_system {
        bail!(
            "refusing to clean free space on the SYSTEM/boot volume — pass --allow-system-volume to proceed \
             (a large safety margin is still kept)."
        );
    }
    fill_free_space(dir, margin_bytes, max_bytes, system, space, |p| fs::remove_dir_all(p))
}

/// Remove the fill folder. One that stays keeps its space taken, so that is an error.
fn remove_fill(fill_dir: &Path, remove: impl Fn(&Path) -> std::io::Result<()>) -> Result<()> {
    match remove(fill_dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            bail!("could not remove {}: {e}. Delete it by hand to get the space back.", fill_dir.display())
        }
        _ => Ok(()),
    }
}

/// The clean itself, after the system volume check.
fn fill_free_space(
    dir: &Path,
    margin_bytes: Option<u64>,
    max_bytes: Option<u64>,
    system: bool,
    space: impl Fn(&Path) -> Result<(u64, u64)>,
    remove: impl Fn(&Path) -> std::io::Result<()>,
) -> Result<CleanReport> {
    let fill_dir = dir.join(FILL_DIR);
    // An interrupted run leaves its fill behind. It has to go before the free space is measured.
    remove_fill(&fill_dir, &remove)?;
    let (free, total) = space(dir)?;
    let (free, margin, budget) = budget_for(free, total, margin_bytes, max_bytes, system);
    fs::create_dir_all(&fill_dir)?;
    let fill = fill_dir.join("fill.bin");
    let mut written: u64 = 0;
    let buf = vec_random(STEP)?;
    let res = (|| -> Result<()> {
        let mut f = OpenOptions::new().create(true).write(true).truncate(true).open(&fill)?;
        while written < budget {
            let n = ((budget - written) as usize).min(STEP);
            f.write_all(&buf[..n])?;
            written += n as u64;
        }
        f.flush()?;
        let _ = f.sync_all();
        Ok(())
    })();
    remove_fill(&fill_dir, &remove)?; // deleting the fill TRIMs those blocks on an SSD
    res?;
    Ok(CleanReport { written_bytes: written, free_before: free, margin })
}

/// SSD-appropriate clean: issue TRIM/discard for the volume's unused space — removes deleted data from
/// the drive's host-visible read path WITHOUT the overwrite (no wear, no false assurance). Not a
/// host-verifiable physical erase; encryption is what actually protects the residue on flash.
pub fn trim_free_space(dir: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        let letter = dir
            .canonicalize()
            .ok()
            .and_then(|p| {
                let s = p.to_string_lossy().to_string();
                let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
                s.chars().next().map(|c| c.to_string())
            })
            .unwrap_or_default();
        if letter.is_empty() {
            bail!("could not determine the drive letter for {}", dir.display());
        }
        let script = format!("Optimize-Volume -DriveLetter {letter} -ReTrim -ErrorAction Stop");
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .map_err(|e| anyhow::anyhow!("could not run PowerShell for TRIM on {letter}: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if err.trim().is_empty() {
                bail!("Optimize-Volume failed on {letter}: {}", out.status);
            }
            bail!("Optimize-Volume failed on {letter}: {}", err.trim());
        }
        Ok(format!("issued TRIM/Unmap for unused sectors on {letter}: (Optimize-Volume -ReTrim)"))
    }
    #[cfg(not(windows))]
    {
        let out = run("fstrim", &["-v", &dir.to_string_lossy()]);
        if out.trim().is_empty() {
            bail!("fstrim produced no output — needs privileges, or discard isn't supported here");
        }
        Ok(format!("fstrim: {}", out.trim()))
    }
}

/// Clean a volume the RIGHT way for its media: TRIM on SSD (no wear), overwrite-fill on HDD/unknown.
pub fn clean_volume(dir: &Path, max_bytes: Option<u64>, allow_system: bool) -> Result<String> {
    match crate::detect::probe(dir).media {
        crate::detect::Media::Ssd => {
            let msg = trim_free_space(dir)?;
            Ok(format!(
                "SSD — {msg}. (TRIM removes it from the host read path; physical erase is deferred to the controller and is not host-verifiable — full-disk encryption is what protects the residue.)"
            ))
        }
        m => {
            let r = clean_free_space(dir, None, max_bytes, allow_system)?;
            Ok(format!(
                "{}: wrote ~{} MiB of random fill then removed it (kept {} MiB margin).",
                m.as_str(),
                r.written_bytes >> 20,
                r.margin >> 20
            ))
        }
    }
}

fn vec_random(n: usize) -> Result<Vec<u8>> {
    // one random block reused across writes (fresh randomness per install pass is not needed to overwrite)
    let mut v = vec![0u8; n];
    let chunk = random_bytes::<4096>()?;
    for c in v.chunks_mut(4096) {
        let m = c.len();
        c.copy_from_slice(&chunk[..m]);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stands in for the BSD `df` that macOS ships. It takes `-k` and `-P`; given any other option it prints
    /// usage on stderr and leaves stdout empty.
    fn bsd_df(table: &'static str) -> impl Fn(&str, &[&str]) -> String {
        move |cmd, args| {
            assert_eq!(cmd, "df");
            let (flags, paths): (Vec<&str>, Vec<&str>) = args.iter().copied().partition(|a| a.starts_with('-'));
            let known = flags.iter().all(|f| f[1..].chars().all(|c| c == 'k' || c == 'P'));
            let posix_kib = flags.iter().any(|f| f.contains('k')) && flags.iter().any(|f| f.contains('P'));
            assert_eq!(paths.len(), 1, "one path: {args:?}");
            if known && posix_kib {
                table.to_string()
            } else {
                String::new()
            }
        }
    }

    fn mac_space(table: &'static str) -> Result<(u64, u64)> {
        space_mac(Path::new("/Volumes/Spare/old"), bsd_df(table))
    }

    #[test]
    fn mac_free_space_is_read_from_bsd_df() {
        let got = mac_space(
            "Filesystem   1024-blocks      Used Available Capacity  Mounted on\n\
             /dev/disk3s5   482797652 301234567 159876543    66%    /System/Volumes/Data\n",
        )
        .unwrap();
        assert_eq!(got, (159_876_543 * 1024, 482_797_652 * 1024));
    }

    #[test]
    fn mac_free_space_survives_spaces_in_names_and_inode_columns() {
        let got = mac_space(
            "Filesystem          1024-blocks Used Available Capacity iused ifree %iused  Mounted on\n\
             //me@server/My Share       4000 1000      3000    25%      12    34    26%   /Volumes/My Share\n",
        )
        .unwrap();
        assert_eq!(got, (3000 * 1024, 4000 * 1024));
    }

    #[test]
    fn mac_free_space_below_zero_counts_as_none() {
        let got = mac_space(
            "Filesystem 1024-blocks Used Available Capacity  Mounted on\n\
             /dev/disk2s1      1000 1000       -50   106%    /Volumes/Spare\n",
        )
        .unwrap();
        assert_eq!(got, (0, 1000 * 1024));
    }

    #[test]
    fn mac_free_space_that_cannot_be_read_is_an_error() {
        for table in [
            "",
            "Filesystem 1024-blocks Used Available Capacity  Mounted on\n",
            "Filesystem 1024-blocks Used Available Capacity  Mounted on\n/dev/disk2s1 0 0 0 100% /Volumes/Spare\n",
            "Filesystem 1024-blocks Used Available Capacity  Mounted on\n/dev/disk2s1 lots of text\n",
        ] {
            let err = mac_space(table).unwrap_err().to_string();
            assert!(err.contains("could not read disk free space"), "{table:?} -> {err}");
        }
    }

    fn mac_volumes(path: &Path) -> Option<u64> {
        match path.to_str()? {
            "/" => Some(1),
            "/System/Volumes/Data" | "/Users/me/old" => Some(2),
            "/Volumes/Spare/old" => Some(3),
            _ => None,
        }
    }

    #[test]
    fn mac_data_volume_counts_as_the_system_volume() {
        assert!(is_system_mac(Path::new("/"), mac_volumes));
        assert!(is_system_mac(Path::new("/Users/me/old"), mac_volumes));
        assert!(!is_system_mac(Path::new("/Volumes/Spare/old"), mac_volumes));
        assert!(is_system_mac(Path::new("/gone"), mac_volumes));
    }

    #[test]
    fn mac_without_a_data_volume_compares_with_the_root() {
        let old = |p: &Path| match p.to_str()? {
            "/" | "/Users/me/old" => Some(1),
            "/Volumes/Spare/old" => Some(3),
            _ => None,
        };
        assert!(is_system_mac(Path::new("/Users/me/old"), old));
        assert!(!is_system_mac(Path::new("/Volumes/Spare/old"), old));
    }

    /// An empty folder for one test. These tests fake the free space and cap the fill at nothing.
    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sdfill-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn roomy(_: &Path) -> Result<(u64, u64)> {
        Ok((60 * GIB, 100 * GIB))
    }

    fn denied() -> std::io::Error {
        std::io::Error::from(std::io::ErrorKind::PermissionDenied)
    }

    #[test]
    fn a_leftover_fill_is_removed_before_free_space_is_measured() {
        let dir = scratch("leftover");
        let left = dir.join(FILL_DIR);
        fs::create_dir_all(&left).unwrap();
        fs::write(left.join("fill.bin"), b"left by Ctrl-C").unwrap();
        let space = |p: &Path| if left.exists() { Ok((GIB, 100 * GIB)) } else { roomy(p) };
        let report = fill_free_space(&dir, None, Some(0), false, space, |p| fs::remove_dir_all(p)).unwrap();
        assert_eq!(report.free_before, 60 * GIB);
        assert!(!left.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_leftover_fill_that_cannot_be_removed_is_reported() {
        let dir = scratch("stuck-before");
        fs::create_dir_all(dir.join(FILL_DIR)).unwrap();
        let got = fill_free_space(&dir, None, Some(0), false, roomy, |_| Err(denied()));
        let err = got.err().expect("a fill that stays must not count as a clean").to_string();
        assert!(err.contains("could not remove") && err.contains(FILL_DIR), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_fill_that_cannot_be_removed_is_reported() {
        let dir = scratch("stuck-after");
        let remove = |p: &Path| if p.join("fill.bin").exists() { Err(denied()) } else { fs::remove_dir_all(p) };
        let got = fill_free_space(&dir, None, Some(0), false, roomy, remove);
        let err = got.err().expect("a fill that stays must not count as a clean").to_string();
        assert!(err.contains("could not remove") && err.contains(FILL_DIR), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
