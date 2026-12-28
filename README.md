# Secure Delete

Deleted files can leave data on disk. Secure Delete shows which methods your drive supports and where copies might remain.

[![License: MIT](https://img.shields.io/github/license/LxveAce/secure-delete)](LICENSE)
[![Stars](https://img.shields.io/github/stars/LxveAce/secure-delete?style=social)](https://github.com/LxveAce/secure-delete/stargazers)

[Cyber Controller](https://cybercontroller.org) · [LxveLabs](https://lxvelabs.com) · [Discord](https://discord.gg/lxvelabs)

Secure Delete is a file wiper from LxveAce at LxveLabs. It covers some of the same jobs as `shred`, `sdelete`, BleachBit and VeraCrypt. Use it only on data you own or have permission to wipe. What it can guarantee depends on the drive.

> [!WARNING]
> This permanently erases data. It defaults to safe: `overwrite` does nothing without `--execute` and a matching `--confirm`, and it refuses symlinks and directories. Keys stay in zeroized memory and never touch the disk in the clear. Use it on your own data. See [SAFETY.md](SAFETY.md).

## What happens when you delete a file

When you delete a file or empty the trash, the operating system removes the link to
the file and marks the space as free. The bytes can stay on disk until something else
overwrites them. That's how recovery tools find deleted files.

A 2025 survey found recoverable personal data on about 42% of second-hand drives,
including bank details, IDs and documents the sellers thought they'd deleted.

## Overwriting isn't enough on an SSD

On a spinning hard drive, overwriting a file's bytes really does destroy them. One pass is enough; the old 7-pass and 35-pass rituals are myths on modern hardware.

An SSD can put new data in a different cell and leave the original in flash the operating system can’t reach. A UC San Diego study recovered 4% to 75% of the data after attempts to overwrite entire drives. Overwriting a single file on an SSD is best effort. No tool can promise that the original is unrecoverable.

## Quiet mode and vault mode

Once enabled, **quiet mode** cleans free space on a schedule. You delete files as usual. There are no delete hooks and no kernel driver.

On an HDD, the cleaner leaves a safety margin of 1 GiB or 10% of the volume, whichever is larger. Deleted data can remain in that untouched space. If free space is at or below the margin, the cleaner overwrites nothing. On an SSD, it requests TRIM, except on macOS (see below). That does not verify physical erasure.

On Windows, quiet mode cannot trim an SSD in the background because it lacks the administrator rights required for TRIM.

macOS works differently, and this has not been run on a Mac:

- The tool asks `diskutil` whether the drive is solid state. If it is, `clean` writes nothing: an overwrite can't reliably reach the flash and wears the drive, and the tool can't request TRIM on macOS. There is no option to force the overwrite, on macOS or elsewhere.
- If `diskutil` says the drive is not solid state, or doesn't say, `clean` overwrites free space. macOS may not recognize an SSD behind a USB adapter, so that can happen to one. `detect` shows what the tool was told.
- `status` can't see FileVault. It says it found no encryption even when FileVault is on, and it reports TRIM as unknown.
- A folder on any volume in the startup disk's APFS container needs `--allow-system-volume`.
- APFS snapshots keep old blocks, and the clean doesn't reach them.
- `install` doesn't schedule anything. `service` repeats the clean while it runs. Where it overwrites, each pass writes all the free space above the margin, so set a long `--interval` or run `clean` only when you need it.

**Vault mode** encrypts each file with its own key. Cryptographic erase (NIST SP 800-88r2) depends on whether a usable copy of that key survives. An SSD can retain an older wrapped key even after the vault changes keys. Someone who recovers that copy and knows the passphrase may be able to read the file. A TPM adds protection, but the guarantee depends on the platform.

## What it can and can't guarantee

The tool never just says your wiped data is "unrecoverable." What you actually get depends on the drive:

- **HDD.** Overwrite works. One pass and that file's blocks are gone.
- **SSD.** Overwriting can't reliably reach the flash, and it wears the drive for nothing, so quiet mode issues TRIM instead (on macOS it can't, and writes nothing to an SSD). TRIM drops the data from the drive's host-visible read path, but the physical erase happens whenever the controller gets around to it, so it isn't a verified wipe. The thing that actually protects deleted data on an SSD is full-disk encryption, because then the leftover bytes are already ciphertext. Run `secure-delete status` and it tells you whether your drive is encrypted and TRIM is on, and what to turn on if not (on macOS it can't read either one).
- **Vault (crypto-erase).** Protection depends on the file entering the vault encrypted and the key staying private. Plaintext copies or keys in swap or hibernation files can defeat it. Windows keeps a wrapped key on disk that only the original TPM can use. After the file is deleted, someone with only a flash image and the passphrase still can't open the vault. This adds protection, but it doesn't guarantee erasure inside the chip. On Linux the key stays in the TPM and eviction takes place inside the chip.
- **Whole drive.** For disposal, the drive's own hardware secure-erase (NVMe or ATA Sanitize) is the real wipe. Run `secure-delete sanitize <path>` and it works out your drive and interface and prints the exact command, with the caveats. It runs nothing itself; you run the command after reading it.

## Drive and filesystem limits

| Storage / FS | File overwrite | What we'll claim | What to use instead |
|---|---|---|---|
| HDD, in-place FS | reliable, 1 pass | "current blocks overwritten; recovery infeasible" | overwrite + free-space wipe |
| SSD / NVMe / flash | unreliable | never "unrecoverable" | crypto-erase; hardware Sanitize to dispose |
| CoW / snapshot FS (btrfs, ZFS, APFS, ReFS) | old blocks pinned by snapshots | "current blocks only" | crypto-erase; delete snapshots first |
| NTFS resident / compressed / sparse | reallocated on write | (handled) | SDelete-style cluster overwrite + free-MFT fill |

Default is one pass. Multi-pass Gutmann and DoD schemes are obsolete on modern drives; NIST says so, and so does Gutmann. A file wipe also can't reach some other places your data can end up: VSS shadow copies, the pagefile and hiberfil, temp files and thumbnail caches, `$LogFile` and `$UsnJrnl`, filenames left in directory slack, and the SSD's spare and over-provisioned area. Don't count those as wiped.

## What works today

- **`status`** looks at a volume and tells you whether deleted data there is actually safe: HDD or SSD, whether it's encrypted and how much of it, and whether TRIM is on. On an unencrypted SSD it tells you to turn on full-disk encryption, because overwriting won't save you there. `detect` gives you just the media type and filesystem.
- **Quiet clean.** `clean` overwrites free space on an HDD and issues TRIM on an SSD (on macOS it writes nothing to an SSD). `service` keeps it running on a schedule, and `install` sets the whole thing up in one command (on Windows: per-user, no admin, no visible window).
- **The vault.** `init`, `add`, `list`, `open`, `shred`, `rekey`. Shred destroys a file's key and re-keys the vault. `rekey` changes the passphrase and re-keys everything, which is the software way to kill any stale key material an SSD left behind.
- **TPM-backed vault.** `init --tpm` ties the vault to this machine's TPM, so opening it needs both the hardware and the passphrase. `hardware-shred` rotates the TPM key. Windows keeps a wrapped key on disk that only the original TPM can use. After the file is deleted, someone with only a flash image and the passphrase still can't open the vault. This adds protection, but it doesn't guarantee erasure inside the chip. If the TPM ever dies you reopen with a one-time recovery code (`recover`), and `vault-status` tells you whether the hardware key is still there. Works on Windows (Platform Crypto Provider, no admin) and Linux (tpm2-tools, verified in CI against an emulated TPM). macOS Secure Enclave is designed but not built yet.
- **`overwrite`** wipes a single file in place, real on an HDD and best-effort on an SSD, behind a confirmation gate.
- **`sanitize`** is the disposal helper: it detects the drive behind a path and prints its hardware secure-erase command (`nvme sanitize` or the `hdparm` sequence), with caveats. Advisory, runs nothing.
- The Rust build produces one self-contained binary. It holds keys in zeroized buffers.
  Thanks to the RustCrypto maintainers for AES-256-GCM, Argon2id and HKDF.

The original v0.1 (Python, tagged [`v0.1.0`](https://github.com/LxveAce/secure-delete/tree/v0.1.0)) still holds the media/filesystem detection and the advisory whole-drive sanitize command, which are being ported over.

## Try it
```
cargo build --release

# is your drive actually protected?
secure-delete status ./folder
secure-delete detect ./folder

# getting rid of the whole drive? print its hardware erase command
secure-delete sanitize ./folder

# quiet mode: overwrite on HDD, TRIM on SSD (macOS: SSD left alone)
secure-delete clean   ./folder                         # dry-run: shows the plan, writes nothing
secure-delete clean   ./folder --execute               # do it (add --allow-system-volume for C:/ or /)
secure-delete service ./folder --interval 3600         # clean now, then hourly

# vault mode: crypto-erase, even on SSD
export SECURE_DELETE_PASSPHRASE="your passphrase"
secure-delete init  ./myvault                          # software vault
secure-delete init  ./myvault --tpm                    # or bind it to this machine's TPM (prints a recovery code)
secure-delete add   ./myvault ./secret.pdf             # encrypted the moment it goes in
secure-delete shred ./myvault <id>                     # destroy the key and re-key the vault
secure-delete hardware-shred ./myvault                 # TPM vaults: rotate the hardware key
secure-delete vault-status ./myvault                   # is the hardware key still reachable?
SECURE_DELETE_NEW_PASSPHRASE="new" secure-delete rekey ./myvault   # change the passphrase, re-key everything

cargo test
```

## Run it in the background
`install` tries to schedule background cleaning and run an initial clean. Use `--no-initial-clean` to skip the first clean. Check the installer output even if it reports success. It can skip the first clean after an error or fail to activate the schedule.
```
secure-delete install C:\ --allow-system-volume     # Windows: per-user, no admin, no window
secure-delete install /home --interval 21600        # pick the volume and how often (seconds)
secure-delete install C:\ --dry-run                 # show what it would register, change nothing
secure-delete uninstall C:\                          # stop it (already-cleaned data can't be brought back)
```
On Windows, the installer adds a per-user login entry under `HKCU\…\Run` to start the background `service` without a visible window or admin rights. On Linux, it writes a systemd user service and timer. If it can't enable the timer, for example because there's no systemd user session, it prints two commands to finish setup by hand. On macOS it writes those same systemd files and prints those commands, but macOS has no systemd, so nothing is scheduled. The first clean still runs unless you skip it. On an SSD it writes nothing.

## Version history and plans

- **v0.1 (Python).** Per-file overwrite, guards, media/FS detection, free-space wipe, advisory sanitize. Tagged `v0.1.0`.
- **v0.2 (Rust).** The `status` advisor, media-aware quiet clean (overwrite on HDD, TRIM on SSD), the crypto-erase vault (`init`/`add`/`list`/`open`/`shred`), per-file overwrite.
- **v0.2.3.** Whole-vault `rekey` (a passphrase change re-keys everything), the software way to close the SSD residue.
- **v0.3.0.** An opt-in TPM-backed vault root (`init --tpm`) and `hardware-shred` that closes the SSD residue in hardware, a one-time recovery kit with `recover`, and `vault-status`. Windows complete; Linux and macOS roots designed.
- **v0.3.1.** One-command `install`/`uninstall` for quiet mode. On Windows a per-user, no-admin, hidden login entry that runs the background clean; on Linux a generated systemd unit and timer.
- **v0.3.2 (current).** The Linux tpm2-tools hardware root. The key is sealed into a persisted, evictable TPM object, so `hardware-shred` evicting it is a true in-hardware erase, stronger than the on-disk key blob Windows uses. Verified in CI against an emulated TPM.
- **v0.3.3.** Linux `install` now writes and enables the systemd user service and timer itself, instead of just printing them, matching the one-command setup Windows already had.
- **v0.3.4 (current).** A `sanitize` command that detects your drive and interface and prints the exact hardware secure-erase command for disposal. Advisory, runs nothing.
- **Planned.** I'd like to add a desktop app and an fscrypt protected folder. Secure Enclave support on macOS needs a signed Swift helper and Apple hardware.

For the safeguards and the limits, read [SAFETY.md](SAFETY.md).

## Ground rules

Use Secure Delete only on your own data. The defaults protect against accidental changes,
and the guarantees depend on the drive. It works offline and sends no telemetry.

---
Built by LxveAce, part of [LxveLabs](https://lxvelabs.com). If you have a question or an idea, ask on [Discord](https://discord.gg/lxvelabs) or open an issue.
