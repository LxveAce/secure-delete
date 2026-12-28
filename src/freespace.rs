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
use crate::detect::Media;
use crate::held::{Folder, FILL_FILE};
use anyhow::{anyhow, bail, Result};
use std::fs::{self, File};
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

#[cfg(target_os = "macos")]
fn space(path: &Path) -> Result<(u64, u64)> {
    crate::macos::space(path, run)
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
        crate::macos::is_system(path, |p| fs::metadata(p).ok().map(|m| m.dev()), run)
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
    fill_free_space(dir, margin_bytes, max_bytes, system, space, |_| {})
}

/// What a clean finds where its fill folder goes. `Ok(None)`: nothing. `Ok(Some(has_fill))`: the folder an
/// earlier run left, which a clean removes. Anything else is an error that says why a clean stops there.
pub fn leftover(dir: &Path) -> Result<Option<bool>> {
    let fill_dir = dir.join(FILL_DIR);
    match fs::symlink_metadata(&fill_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => bail!("could not check {}: {e}", fill_dir.display()),
        Ok(found) if !found.is_dir() => bail!(
            "{} is a link or a file, not a folder. Nothing was written; remove it and run again.",
            fill_dir.display()
        ),
        Ok(_) => {}
    }
    let unreadable = |e: std::io::Error| anyhow!("could not look inside {}: {e}", fill_dir.display());
    let mut has_fill = false;
    for entry in fs::read_dir(&fill_dir).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        if entry.file_name() != FILL_FILE || !entry.file_type().map_err(unreadable)?.is_file() {
            bail!(
                "{} holds {:?}, which a clean did not put there. Nothing was removed or written; move it somewhere \
                 else and run again.",
                fill_dir.display(),
                entry.file_name()
            );
        }
        has_fill = true;
    }
    Ok(Some(has_fill))
}

/// Remove the fill folder an earlier run left: its fill file, then the folder if that emptied it.
fn clear_leftover(dir: &Path) -> Result<()> {
    if leftover(dir)?.is_none() {
        return Ok(());
    }
    let fill_dir = dir.join(FILL_DIR);
    let folder = Folder::hold(&fill_dir)
        .map_err(|e| anyhow!("could not open {}: {e}. Nothing was written.", fill_dir.display()))?;
    leftover(dir)?; // again now that it is held, so that what was checked is what gets removed
    folder.remove_leftover().map_err(|e| {
        let fill = fill_dir.join(FILL_FILE);
        anyhow!("could not remove {}: {e}. Delete it by hand to get the space back.", fill.display())
    })?;
    folder.remove().map_err(|e| anyhow!("could not remove {}: {e}. Nothing was written.", fill_dir.display()))
}

/// Make the fill folder with mode 0700. Fails if anything is already there, a link included.
#[cfg(unix)]
fn make_fill_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn make_fill_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

/// The clean itself, after the system volume check. `during` lets a test act while the fill folder is in use.
fn fill_free_space(
    dir: &Path,
    margin_bytes: Option<u64>,
    max_bytes: Option<u64>,
    system: bool,
    space: impl Fn(&Path) -> Result<(u64, u64)>,
    during: impl FnOnce(&Path),
) -> Result<CleanReport> {
    // An interrupted run can leave its fill behind. It has to go before the free space is measured.
    clear_leftover(dir)?;
    let (free, total) = space(dir)?;
    let (free, margin, budget) = budget_for(free, total, margin_bytes, max_bytes, system);
    let buf = vec_random(STEP)?;
    let fill_dir = dir.join(FILL_DIR);
    make_fill_dir(&fill_dir)
        .map_err(|e| anyhow!("could not make {}: {e}. Nothing was written.", fill_dir.display()))?;
    let folder = Folder::hold(&fill_dir)
        .map_err(|e| anyhow!("could not open {}: {e}. Nothing was written.", fill_dir.display()))?;
    let mut fill = match folder.create_fill() {
        Ok(fill) => fill,
        Err(e) => {
            let _ = folder.remove(); // goes only if it is empty
            bail!("could not make a fill file in {}: {e}. Nothing was written.", fill_dir.display());
        }
    };
    let res = write_fill(&mut fill, &buf, budget);
    during(&fill_dir);
    // Deleting the fill TRIMs those blocks on an SSD.
    folder.remove_fill(fill).map_err(|e| {
        let fill = fill_dir.join(FILL_FILE);
        anyhow!("could not remove {}: {e}. Delete it by hand to get the space back.", fill.display())
    })?;
    folder.remove().map_err(|e| {
        anyhow!("{} was left in place: {e}. Look at what is in it before you delete it.", fill_dir.display())
    })?;
    Ok(CleanReport { written_bytes: res?, free_before: free, margin })
}

/// Write `budget` bytes into the fill, over and over from `block`.
fn write_fill(f: &mut File, block: &[u8], budget: u64) -> Result<u64> {
    let mut written: u64 = 0;
    while written < budget {
        let n = (budget - written).min(block.len() as u64) as usize;
        f.write_all(&block[..n])?;
        written += n as u64;
    }
    f.flush()?;
    let _ = f.sync_all();
    Ok(written)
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

/// Why `clean` leaves a solid state drive alone on macOS.
pub const MAC_SSD_SKIP: &str =
    "an overwrite can't reliably reach the flash and wears the drive, and this tool can't request TRIM on macOS";

/// Clean a volume the RIGHT way for its media: TRIM on SSD (no wear), overwrite-fill on HDD/unknown. On macOS
/// there is no TRIM to request, so an SSD is left alone.
pub fn clean_volume(dir: &Path, max_bytes: Option<u64>, allow_system: bool) -> Result<String> {
    clean_media(
        crate::detect::probe(dir).media,
        cfg!(target_os = "macos"),
        || trim_free_space(dir),
        || clean_free_space(dir, None, max_bytes, allow_system),
    )
}

fn clean_media(
    media: Media,
    mac: bool,
    trim: impl FnOnce() -> Result<String>,
    overwrite: impl FnOnce() -> Result<CleanReport>,
) -> Result<String> {
    match media {
        Media::Ssd if mac => bail!(
            "SSD: nothing was written, because {MAC_SSD_SKIP}. Full-disk encryption (FileVault) is what protects \
             deleted data there."
        ),
        Media::Ssd => {
            let msg = trim()?;
            Ok(format!(
                "SSD — {msg}. (TRIM removes it from the host read path; physical erase is deferred to the controller and is not host-verifiable — full-disk encryption is what protects the residue.)"
            ))
        }
        m => {
            let r = overwrite()?;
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

    #[test]
    fn a_leftover_fill_is_removed_before_free_space_is_measured() {
        let dir = scratch("leftover");
        let left = dir.join(FILL_DIR);
        fs::create_dir_all(&left).unwrap();
        fs::write(left.join("fill.bin"), b"left by Ctrl-C").unwrap();
        let space = |p: &Path| if left.exists() { Ok((GIB, 100 * GIB)) } else { roomy(p) };
        let report = clean(&dir, space).unwrap();
        assert_eq!(report.free_before, 60 * GIB);
        assert!(!left.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_leftover_folder_is_no_obstacle() {
        let dir = scratch("empty-leftover");
        fs::create_dir_all(dir.join(FILL_DIR)).unwrap();
        clean(&dir, roomy).unwrap();
        assert!(!dir.join(FILL_DIR).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn leftover_says_what_a_clean_will_find() {
        let dir = scratch("finds");
        let folder = dir.join(FILL_DIR);
        assert_eq!(leftover(&dir).unwrap(), None);
        fs::create_dir(&folder).unwrap();
        assert_eq!(leftover(&dir).unwrap(), Some(false));
        fs::write(folder.join("fill.bin"), b"left by Ctrl-C").unwrap();
        assert_eq!(leftover(&dir).unwrap(), Some(true));
        fs::write(folder.join("notes.txt"), b"keep me").unwrap();
        let why = leftover(&dir).expect_err("not ours to clear").to_string();
        assert!(why.contains("notes.txt") && why.contains("did not put there"), "{why}");
        assert!(folder.join("fill.bin").exists(), "looking removes nothing");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_leftover_fill_that_cannot_be_removed_is_reported() {
        let dir = scratch("stuck-before");
        let left = dir.join(FILL_DIR);
        fs::create_dir_all(&left).unwrap();
        fs::write(left.join("fill.bin"), b"left by Ctrl-C").unwrap();
        // Windows: a handle that does not share deletion. Unix: a folder nothing can be removed from.
        #[cfg(windows)]
        let _open = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().read(true).share_mode(1 | 2).open(left.join("fill.bin")).unwrap()
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&left, fs::Permissions::from_mode(0o500)).unwrap();
        }
        #[cfg(unix)]
        if fs::write(left.join("probe"), b"").is_ok() {
            eprintln!("skipped: this account can write into a read-only folder");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let got = clean_with(&dir, |_| panic!("nothing may be written"));
        let err = got.err().expect("a fill that stays must not count as a clean").to_string();
        assert!(err.contains("could not remove") && err.contains("fill.bin"), "{err}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&left, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_fill_that_cannot_be_removed_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("stuck-after");
        let folder = dir.join(FILL_DIR);
        let mut locked = false;
        let got = clean_with(&dir, |fill_dir| {
            fs::set_permissions(fill_dir, fs::Permissions::from_mode(0o500)).unwrap();
            locked = fs::write(fill_dir.join("probe"), b"").is_err();
        });
        if locked {
            let err = got.err().expect("a fill that stays must not count as a clean").to_string();
            assert!(err.contains("could not remove") && err.contains("fill.bin"), "{err}");
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        } else {
            eprintln!("skipped: this account can write into a read-only folder");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_fill_another_program_still_has_open_is_waited_for() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch("lingering");
        let mut reader = None;
        clean_with(&dir, |fill_dir| {
            let open = std::fs::OpenOptions::new().read(true).share_mode(7).open(fill_dir.join("fill.bin")).unwrap();
            reader = Some(std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(400));
                drop(open);
            }));
        })
        .unwrap();
        reader.unwrap().join().unwrap();
        assert!(!dir.join(FILL_DIR).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A folder to clean and, outside it, a folder holding someone else's `fill.bin`.
    fn planted(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let root = scratch(tag);
        let cleaned = root.join("cleaned");
        let theirs = root.join("theirs");
        fs::create_dir_all(&cleaned).unwrap();
        fs::create_dir_all(&theirs).unwrap();
        fs::write(theirs.join("fill.bin"), b"their data").unwrap();
        (root, cleaned, theirs)
    }

    /// A link to a folder: a symlink, or on Windows a junction, which needs no special rights.
    fn link_folder(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        {
            let made = Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
            assert!(made.status.success(), "mklink /J: {}", String::from_utf8_lossy(&made.stderr));
        }
    }

    fn clean(dir: &Path, space: impl Fn(&Path) -> Result<(u64, u64)>) -> Result<CleanReport> {
        fill_free_space(dir, None, Some(0), false, space, |_| {})
    }

    #[test]
    fn a_linked_fill_folder_is_refused() {
        let (root, cleaned, theirs) = planted("linked");
        link_folder(&theirs, &cleaned.join(FILL_DIR));
        let err = clean(&cleaned, roomy).err().expect("a linked fill folder must be refused").to_string();
        assert!(err.contains("not a folder"), "{err}");
        assert_eq!(fs::read(theirs.join("fill.bin")).unwrap(), b"their data");
        assert!(fs::symlink_metadata(cleaned.join(FILL_DIR)).is_ok(), "the link is left for its owner to look at");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_where_the_fill_folder_goes_is_refused() {
        let (root, cleaned, _) = planted("file");
        fs::write(cleaned.join(FILL_DIR), b"their data").unwrap();
        let err = clean(&cleaned, roomy).err().expect("a file there must be refused").to_string();
        assert!(err.contains("not a folder"), "{err}");
        assert_eq!(fs::read(cleaned.join(FILL_DIR)).unwrap(), b"their data");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_link_planted_before_the_fill_folder_is_made_is_not_followed() {
        let (root, cleaned, theirs) = planted("raced");
        // The free space is read between removing a leftover and making the folder, so this lands in that gap.
        let space = |p: &Path| {
            link_folder(&theirs, &cleaned.join(FILL_DIR));
            roomy(p)
        };
        let got = clean(&cleaned, space);
        assert_eq!(fs::read(theirs.join("fill.bin")).unwrap(), b"their data");
        assert!(got.is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_fill_is_never_opened_over_an_existing_file() {
        let (root, cleaned, theirs) = planted("hard-link");
        fs::hard_link(theirs.join("fill.bin"), cleaned.join("fill.bin")).unwrap();
        let got = Folder::hold(&cleaned).unwrap().create_fill();
        assert_eq!(fs::read(theirs.join("fill.bin")).unwrap(), b"their data");
        assert!(got.is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_fill_is_never_opened_through_a_symlink() {
        let (root, cleaned, theirs) = planted("symlink");
        let fill = cleaned.join("fill.bin");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(theirs.join("fill.bin"), &fill);
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(theirs.join("fill.bin"), &fill);
        match made {
            // Windows lets only some accounts make a file symlink.
            Err(e) => eprintln!("skipped: this account cannot make a file symlink ({e})"),
            Ok(()) => {
                let got = Folder::hold(&cleaned).unwrap().create_fill();
                assert_eq!(fs::read(theirs.join("fill.bin")).unwrap(), b"their data");
                assert!(got.is_err());
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_link_is_not_held() {
        let (root, cleaned, theirs) = planted("unheld");
        link_folder(&theirs, &cleaned.join(FILL_DIR));
        assert!(Folder::hold(&cleaned.join(FILL_DIR)).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    /// One clean with room to spare and a fill of 4 KiB; `during` runs while the fill folder is in use.
    fn clean_with(dir: &Path, during: impl FnOnce(&Path)) -> Result<CleanReport> {
        fill_free_space(dir, None, Some(4096), false, roomy, during)
    }

    #[test]
    fn a_fill_folder_holding_anything_else_is_refused_and_left_whole() {
        for (tag, names) in [
            ("other", &["notes.txt"][..]),
            ("beside", &["fill.bin", "notes.txt"][..]),
            ("nested", &["fill.bin/notes.txt"][..]),
        ] {
            let dir = scratch(tag);
            let folder = dir.join(FILL_DIR);
            for name in names {
                fs::create_dir_all(folder.join(name).parent().unwrap()).unwrap();
                fs::write(folder.join(name), b"keep me").unwrap();
            }
            let got = clean_with(&dir, |_| {});
            for name in names {
                assert_eq!(fs::read(folder.join(name)).ok().as_deref(), Some(&b"keep me"[..]), "{tag}: {name}");
            }
            let err = got.err().expect("the folder is not ours to clear").to_string();
            assert!(err.contains("did not put there"), "{err}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// Move the fill folder aside and put `newcomer` where it was, as someone else could while a clean runs.
    /// False if the move was refused.
    fn swap_in(fill_dir: &Path, newcomer: &Path) -> bool {
        if fs::rename(fill_dir, fill_dir.with_extension("aside")).is_err() {
            return false;
        }
        fs::rename(newcomer, fill_dir).unwrap();
        true
    }

    #[test]
    fn a_folder_swapped_in_during_the_run_is_left_alone() {
        let (root, cleaned, theirs) = planted("swapped");
        let mut swapped = false;
        let got = clean_with(&cleaned, |fill_dir| swapped = swap_in(fill_dir, &theirs));
        let theirs_now = if swapped { cleaned.join(FILL_DIR) } else { theirs };
        assert_eq!(fs::read(theirs_now.join("fill.bin")).ok().as_deref(), Some(&b"their data"[..]));
        // Windows refuses to move a folder the clean holds open. Unix allows it, and the clean has to notice.
        assert_eq!(swapped, cfg!(unix));
        assert_eq!(got.is_err(), swapped);
        if swapped {
            let moved = cleaned.join(FILL_DIR).with_extension("aside");
            assert_eq!(fs::read_dir(moved).unwrap().count(), 0, "the run still removes its own fill");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_empty_folder_swapped_in_during_the_run_is_left_alone() {
        let (root, cleaned, _) = planted("swapped-empty");
        let newcomer = root.join("newcomer");
        fs::create_dir_all(&newcomer).unwrap();
        let mut swapped = false;
        let got = clean_with(&cleaned, |fill_dir| swapped = swap_in(fill_dir, &newcomer));
        let newcomer_now = if swapped { cleaned.join(FILL_DIR) } else { newcomer };
        assert!(newcomer_now.is_dir(), "the folder that was swapped in is gone");
        assert_eq!(got.is_err(), swapped);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn what_is_put_in_the_fill_folder_during_the_run_is_kept() {
        let dir = scratch("added");
        let got = clean_with(&dir, |fill_dir| fs::write(fill_dir.join("notes.txt"), b"keep me").unwrap());
        let folder = dir.join(FILL_DIR);
        assert_eq!(fs::read(folder.join("notes.txt")).ok().as_deref(), Some(&b"keep me"[..]));
        assert!(!folder.join("fill.bin").exists(), "the run still removes its own fill");
        let err = got.err().expect("a folder that stays must be reported").to_string();
        assert!(err.contains("left in place") && err.contains(FILL_DIR), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    fn filled() -> Result<CleanReport> {
        Ok(CleanReport { written_bytes: 5 << 20, free_before: 60 * GIB, margin: 10 * GIB })
    }

    #[test]
    fn a_mac_ssd_is_left_alone() {
        let got = clean_media(Media::Ssd, true, || panic!("no TRIM to request"), || panic!("no overwrite"));
        let why = got.expect_err("nothing was cleaned, so this is not a success").to_string();
        assert!(why.contains("nothing was written") && why.contains("TRIM"), "{why}");
    }

    #[test]
    fn an_ssd_elsewhere_is_trimmed_and_not_overwritten() {
        let got = clean_media(Media::Ssd, false, || Ok("issued".into()), || panic!("no overwrite")).unwrap();
        assert!(got.starts_with("SSD — issued."), "{got}");
    }

    #[test]
    fn a_drive_not_known_to_be_solid_state_is_overwritten() {
        for (media, mac) in [(Media::Hdd, true), (Media::Unknown, true), (Media::Hdd, false), (Media::Unknown, false)] {
            let got = clean_media(media, mac, || panic!("no TRIM"), filled).unwrap();
            assert!(got.contains("wrote ~5 MiB"), "{got}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_fill_folder_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode");
        let mut mode = 0;
        clean_with(&dir, |fill_dir| mode = fs::metadata(fill_dir).unwrap().permissions().mode() & 0o777).unwrap();
        assert_eq!(mode, 0o700);
        let _ = fs::remove_dir_all(&dir);
    }
}
