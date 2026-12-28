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
use crate::fill::{Fill, FILL_DIR};
use anyhow::{anyhow, bail, Result};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::Command;

const GIB: u64 = 1 << 30;
const STEP: usize = 64 * 1024 * 1024; // 64 MiB per write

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
    fill_free_space(dir, margin_bytes, max_bytes, system, space, File::sync_all, |_| {})
}

/// What a clean finds in its fill folder and leaves there, as a sentence for the person. It only looks.
pub fn left_behind(dir: &Path) -> Option<String> {
    let folder = dir.join(FILL_DIR);
    if !fs::symlink_metadata(&folder).ok()?.is_dir() {
        // Only Windows still makes its fill in that folder.
        return cfg!(windows)
            .then(|| format!("{} is a link or a file. clean stops there until you remove it.", folder.display()));
    }
    let first = fs::read_dir(&folder).ok()?.next()?.ok()?.file_name();
    Some(format!(
        "{} holds {first:?}. clean leaves it there, because it can't tell who made it. If no clean is running and \
         you didn't put it there, delete it to get the space back.",
        folder.display()
    ))
}

/// The clean itself, after the system volume check. `sync` puts the fill on the disk, and `during` lets a test
/// act while the fill is there.
fn fill_free_space(
    dir: &Path,
    margin_bytes: Option<u64>,
    max_bytes: Option<u64>,
    system: bool,
    space: impl Fn(&Path) -> Result<(u64, u64)>,
    sync: impl Fn(&File) -> std::io::Result<()>,
    during: impl FnOnce(&Path),
) -> Result<CleanReport> {
    let (free, total) = space(dir)?;
    let (free, margin, budget) = budget_for(free, total, margin_bytes, max_bytes, system);
    let buf = vec_random(STEP)?;
    let mut fill = Fill::create(dir)
        .map_err(|e| anyhow!("could not make a fill in {}: {e}. Nothing was written.", dir.display()))?;
    let res = write_fill(&mut fill.file, &buf, budget, sync);
    during(dir);
    fill.finish()?; // deleting the fill TRIMs those blocks on an SSD
    Ok(CleanReport { written_bytes: res?, free_before: free, margin })
}

/// Write `budget` bytes into the fill, over and over from `block`, and wait for them to reach the disk. What is
/// still only in memory when the fill goes away may never be written over anything.
fn write_fill(f: &mut File, block: &[u8], budget: u64, sync: impl Fn(&File) -> std::io::Result<()>) -> Result<u64> {
    let mut written: u64 = 0;
    while written < budget {
        let n = (budget - written).min(block.len() as u64) as usize;
        f.write_all(&block[..n])?;
        written += n as u64;
    }
    f.flush()?;
    sync(f).map_err(|e| {
        anyhow!("could not flush the fill to the disk: {e}. The free space may not have been overwritten.")
    })?;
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
    let done = clean_media(
        crate::detect::probe(dir).media,
        cfg!(target_os = "macos"),
        || trim_free_space(dir),
        || clean_free_space(dir, None, max_bytes, allow_system),
    );
    told(done, left_behind(dir))
}

/// Add what was found and left to what a clean reports, whether or not it worked.
fn told(done: Result<String>, note: Option<String>) -> Result<String> {
    let Some(note) = note else { return done };
    match done {
        Ok(said) => Ok(format!("{said}\nNOTE: {note}")),
        Err(why) => Err(anyhow!("{why:#}\nNOTE: {note}")),
    }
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

    /// An empty folder for one test. These tests fake the free space and keep the fill tiny.
    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sdfill-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn roomy(_: &Path) -> Result<(u64, u64)> {
        Ok((60 * GIB, 100 * GIB))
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

    /// One clean that writes nothing.
    fn clean(dir: &Path, space: impl Fn(&Path) -> Result<(u64, u64)>) -> Result<CleanReport> {
        fill_free_space(dir, None, Some(0), false, space, File::sync_all, |_| {})
    }

    /// One clean with room to spare and a fill of 4 KiB; `during` runs while the fill is there.
    fn clean_with(dir: &Path, during: impl FnOnce(&Path)) -> Result<CleanReport> {
        fill_free_space(dir, None, Some(4096), false, roomy, File::sync_all, during)
    }

    /// Every file and folder under `dir`, with the bytes of each file.
    fn tree(dir: &Path) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
        let mut found = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.extend(tree(&path));
                found.push((path, None));
            } else {
                let bytes = fs::read(&path).unwrap_or_default();
                found.push((path, Some(bytes)));
            }
        }
        found.sort();
        found
    }

    #[test]
    fn nothing_found_is_removed() {
        for (tag, names) in [
            ("found-leftover", &["fill.bin"][..]),
            ("found-mixed", &["fill.bin", "notes.txt", "sub/kept.txt"][..]),
        ] {
            let dir = scratch(tag);
            for name in names {
                let path = dir.join(FILL_DIR).join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, b"keep me").unwrap();
            }
            let before = tree(&dir);
            let got = clean_with(&dir, |_| {});
            assert_eq!(tree(&dir), before, "{tag}");
            got.unwrap();
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// Poll for up to 30 seconds.
    fn wait_for(done: impl Fn() -> bool) -> bool {
        (0..600).any(|_| {
            done() || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                false
            }
        })
    }

    #[test]
    fn a_killed_run_leaves_no_fill() {
        const ROOT: &str = "SECURE_DELETE_KILL_TEST";
        if let Some(root) = std::env::var_os(ROOT) {
            // The child process: write a fill, say so, and wait to be killed.
            let root = std::path::PathBuf::from(root);
            let _ = clean_with(&root.join("cleaned"), |_| {
                fs::write(root.join("written"), b"").unwrap();
                std::thread::sleep(std::time::Duration::from_secs(60));
            });
            return;
        }
        let root = scratch("killed");
        let cleaned = root.join("cleaned");
        fs::create_dir(&cleaned).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "freespace::tests::a_killed_run_leaves_no_fill"])
            .env(ROOT, &root)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let wrote = wait_for(|| root.join("written").exists());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(wrote, "the child never wrote its fill");
        // A virus scanner can hold a killed run's file for a moment.
        let gone = wait_for(|| tree(&cleaned).iter().all(|(_, bytes)| bytes.is_none()));
        assert!(gone, "left behind: {:?}", tree(&cleaned).iter().map(|(path, _)| path).collect::<Vec<_>>());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn no_name_while_writing() {
        let dir = scratch("nameless");
        let mut names = None;
        clean_with(&dir, |_| names = Some(fs::read_dir(&dir).unwrap().count())).unwrap();
        assert_eq!(names, Some(0));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The one file in the fill folder of a run under way.
    #[cfg(windows)]
    fn the_fill(dir: &Path) -> std::path::PathBuf {
        fs::read_dir(dir.join(FILL_DIR)).unwrap().next().expect("a fill").unwrap().path()
    }

    #[cfg(windows)]
    #[test]
    fn the_fill_cannot_be_moved_or_removed() {
        let dir = scratch("pinned");
        let mut refused = None;
        clean_with(&dir, |_| {
            let fill = the_fill(&dir);
            refused = Some((fs::remove_file(&fill).is_err(), fs::rename(&fill, dir.join("taken")).is_err()));
        })
        .unwrap();
        assert_eq!(refused, Some((true, true)), "(remove, rename)");
        assert!(!dir.join(FILL_DIR).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_fill_another_program_still_has_open_is_waited_for() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch("lingering");
        let mut reader = None;
        clean_with(&dir, |_| {
            let open = std::fs::OpenOptions::new().read(true).share_mode(7).open(the_fill(&dir)).unwrap();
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

    #[cfg(windows)]
    #[test]
    fn a_fill_that_stays_open_elsewhere_is_reported_and_goes_when_it_is_let_go() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch("held-open");
        let mut reader = None;
        let got = clean_with(&dir, |_| {
            reader = Some(std::fs::OpenOptions::new().read(true).share_mode(7).open(the_fill(&dir)).unwrap());
        });
        let err = got.err().expect("the fill is still there").to_string();
        assert!(err.contains("still open in another program"), "{err}");
        drop(reader);
        assert_eq!(fs::read_dir(dir.join(FILL_DIR)).unwrap().count(), 0, "Windows removes it once let go");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn what_is_put_in_the_fill_folder_during_the_run_is_kept() {
        let dir = scratch("added");
        let notes = dir.join(FILL_DIR).join("notes.txt");
        clean_with(&dir, |_| fs::write(&notes, b"keep me").unwrap()).unwrap();
        assert_eq!(fs::read(&notes).unwrap(), b"keep me");
        assert_eq!(fs::read_dir(dir.join(FILL_DIR)).unwrap().count(), 1, "the run's own fill is gone");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The fill folder is only used on Windows, so only there does something else at its path stop a clean.
    fn stops_only_on_windows(got: Result<CleanReport>) {
        if cfg!(windows) {
            let err = got.err().expect("Windows must refuse").to_string();
            assert!(err.contains("could not make a fill"), "{err}");
        } else {
            got.unwrap();
        }
    }

    #[test]
    fn a_link_where_the_fill_folder_goes_is_not_followed() {
        let (root, cleaned, theirs) = planted("linked");
        link_folder(&theirs, &cleaned.join(FILL_DIR));
        stops_only_on_windows(clean(&cleaned, roomy));
        assert_eq!(fs::read(theirs.join("fill.bin")).unwrap(), b"their data");
        assert_eq!(fs::read_dir(&theirs).unwrap().count(), 1);
        assert!(fs::symlink_metadata(cleaned.join(FILL_DIR)).is_ok(), "the link is left for its owner to look at");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_where_the_fill_folder_goes_is_left_alone() {
        let (root, cleaned, _) = planted("file");
        fs::write(cleaned.join(FILL_DIR), b"their data").unwrap();
        stops_only_on_windows(clean(&cleaned, roomy));
        assert_eq!(fs::read(cleaned.join(FILL_DIR)).unwrap(), b"their data");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_link_planted_before_the_fill_folder_is_made_is_not_followed() {
        let (root, cleaned, theirs) = planted("raced");
        // The free space is read before the fill is made, so this lands in between.
        let space = |p: &Path| {
            link_folder(&theirs, &cleaned.join(FILL_DIR));
            roomy(p)
        };
        stops_only_on_windows(clean(&cleaned, space));
        assert_eq!(fs::read(theirs.join("fill.bin")).unwrap(), b"their data");
        assert_eq!(fs::read_dir(&theirs).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_fill_that_cannot_be_flushed_is_an_error() {
        let dir = scratch("unflushed");
        let sync = |_: &File| Err(std::io::Error::other("the disk said no"));
        let got = fill_free_space(&dir, None, Some(4096), false, roomy, sync, |_| {});
        let err = got.err().expect("bytes that may not be on the disk are not a clean").to_string();
        assert!(err.contains("flush") && err.contains("the disk said no"), "{err}");
        assert!(tree(&dir).iter().all(|(_, bytes)| bytes.is_none()), "the fill still goes");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_person_is_told() {
        let dir = scratch("told");
        assert_eq!(left_behind(&dir), None);
        fs::create_dir(dir.join(FILL_DIR)).unwrap();
        assert_eq!(left_behind(&dir), None, "an empty folder holds no space");
        fs::write(dir.join(FILL_DIR).join("fill.bin"), b"left by an earlier version").unwrap();
        let note = left_behind(&dir).expect("a leftover is worth a note");
        assert!(note.contains("\"fill.bin\"") && note.contains(FILL_DIR), "{note}");
        let done = told(Ok("done".into()), left_behind(&dir)).unwrap();
        assert_eq!(done, format!("done\nNOTE: {note}"));
        let failed = told(Err(anyhow!("no")), left_behind(&dir)).unwrap_err().to_string();
        assert_eq!(failed, format!("no\nNOTE: {note}"));
        assert_eq!(told(Ok("done".into()), None).unwrap(), "done");
        assert!(dir.join(FILL_DIR).join("fill.bin").exists(), "looking removes nothing");

        // A file where the folder goes stops a clean on Windows, and nowhere else.
        let other = scratch("told-file");
        fs::write(other.join(FILL_DIR), b"theirs").unwrap();
        assert_eq!(left_behind(&other).is_some(), cfg!(windows));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&other);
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
}
