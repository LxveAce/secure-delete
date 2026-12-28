# Safety

Secure Delete can permanently destroy data. Check the limits for your drive and vault before you use it.

## Current behavior (v0.3, Rust)
- Dry-run by default. `overwrite` does nothing without `--execute` and a matching `--confirm`, and it refuses symlinks and anything that isn't a regular file.
- `clean` writes into a new file it makes for the run, under a random name, inside the folder you give it. It never opens a file that was already there and never removes one it finds. On Windows the file sits in `.secure-delete-clean-tmp` and is marked delete-on-close, so Windows removes it when the run ends or is killed. That folder is removed only when it is empty. On Linux the file has no name where the filesystem allows that.
- On macOS, and on Linux filesystems without nameless files (FAT and exFAT among them), the file has a name between the call that makes it and the call that removes the name, while it is still empty. Someone who can write to the folder and hits that instant can get a file of their own, or one they may already delete, removed there, and can keep the fill from going away. Some network and FUSE filesystems keep a hidden name until the run ends.
- A power cut during a run on Windows can leave the fill behind, and earlier versions could leave a `fill.bin` in that folder. `clean` says so and leaves it. Delete it yourself to get the space back. Quiet mode on Windows has no window, so run `secure-delete clean <folder>` to see the note.
- The margin is worked out once, when a run starts. Anything else writing to the volume meanwhile, another clean included, can use it.
- On macOS the fill is flushed with `F_FULLFSYNC`, which also asks the drive to write out its own cache. Where a volume does not take that request, a plain `fsync` is used instead. A plain `fsync` does not ask the drive to do that, so a power cut soon after a run can leave part of the free space not overwritten. If the flush fails for any other reason, or the plain `fsync` fails too, the run reports an error.
- The new macOS and Linux fill code has not been run on real disks.
- On macOS, `clean` asks `diskutil` whether the drive is solid state. It writes nothing to an SSD and requests no TRIM. If the answer is no or missing it overwrites free space, which can happen to an SSD behind a USB adapter. A folder on any volume in the startup disk's APFS container needs `--allow-system-volume`. The macOS code is tested with stand-ins for `df`, `diskutil` and the device lookup, and has not been run on a Mac.
- The vault destroys the key, not the bytes. `shred` drops a file's key and re-keys the vault. On a plain software vault (no special hardware) one gap remains: an old wrapped key could still be sitting in unaddressable flash, and recovering a shredded file would take both that exact NAND slot and the passphrase. That's much harder than pulling back a plaintext file, but it isn't a hardware-guaranteed zero. Changing the passphrase with `rekey` closes it in software.
- `init --tpm` ties the vault to this machine's TPM. The master key is wrapped under `HKDF(RWK ‖ KEK)`, where the RWK is sealed by the TPM, so opening the vault needs both the hardware and the passphrase. `hardware-shred` rotates the TPM key. Windows keeps a wrapped key on disk that only the original TPM can use. After the file is deleted, someone with only a flash image and the passphrase still can't open the vault. This adds protection, but it doesn't guarantee erasure inside the chip.
  - Windows uses the Platform Crypto Provider. The wrapped key file is an SRK-wrapped `.PCPKEY` blob.
  - Linux (tpm2-tools): the RWK is sealed into a persisted, evictable object inside the TPM and is never wrapped on disk (the transient blobs stay in `/dev/shm`). Evicting it is a real in-hardware erase. This is the stronger case.
  - macOS Secure Enclave is designed but not built.

  A tampered header can't quietly downgrade a TPM vault to software, because the master seal binds the root descriptor as AEAD associated data. A one-time recovery code is minted by default (skip it with `--i-understand-total-loss`) and survives TPM loss. Guard that code like the data itself: the code, the vault folder, and the passphrase together reopen the vault.
- A TPM vault is tied to one machine. **Copying the vault folder is not a backup.**
  If you clear the TPM, reset the firmware or replace the hardware, you'll need the recovery code.
  `vault-status` reports whether the key is reachable, the key is gone or the TPM is unreachable.
  It never labels the vault "unrecoverable" without qualification.
- Keys are held in zeroized buffers and never hit the disk in the clear. Crypto is RustCrypto (AES-256-GCM, Argon2id, HKDF-SHA256). One thing the tool does not claim to scrub: while a file is open, its plaintext and the unsealed master key sit in RAM, which the OS can page out to the pagefile or hiberfil. For a high-value vault, encrypt the pagefile (`fsutil behavior set encryptpagingfile 1`) and turn off hibernation. The shred guarantee only covers data that was never decrypted into RAM on this machine.
- Use it only on data you own or have permission to erase. It works offline and sends no telemetry.

## Design rules retained from v0.1 (Python, `v0.1.0`)
- Destruction is real but gated. Per-file overwrite and free-space wipe are implemented, but they only run through `engine.execute` / `engine.execute_freespace`, each of which first runs the guard checks (refuse system paths, symlinks, non-files) and an exact-match confirmation (the caller has to supply the resolved target path).
- Dry-run is the default. `engine.plan()` and the CLI without `--execute` only describe what would happen. `--execute` prompts you to type the exact path, or takes `--confirm <path>` for scripts.
- Whole-drive operations are advisory. `crypto_erase_advice` and `whole_drive_sanitize_advice` return the OS command and run nothing themselves.
- Detection is read-only. It reads `/sys`, `findmnt`/`lsblk`, or `Get-*` cmdlets, and never writes to the target.

## Safety fixes (2026-07-20)
These fixes came out of a security review. Tests cover each fix.
- The protected-root check treated `/` as an ancestor, which refused every file on Linux; that's gone, and it now also refuses files sitting directly in a volume or drive root (like `C:\bootmgr`). `SystemRoot` falls back to `C:\Windows`.
- Free-space wipe refuses the system or boot volume unless you pass `--allow-system-volume`, always keeps a margin of at least max(1 GiB, 10% of the volume), writes one growable fill file that the system frees once it is closed, and tells you if its old fill folder still holds something.
- Per-file overwrite opens a validated descriptor with `O_NOFOLLOW` and re-checks it's a regular file, which closes the check-then-open race (TOCTOU).
- A plan labeled `crypto_erase` refuses to overwrite unless you pass `--method overwrite`, so the action always matches the label and nothing gets deleted under a mislabeled plan.
- Free-space reports `performed=False` when nothing was written instead of a false success, and the destructive primitives refuse to run unless they're called through the gated engine.

## Rules for the gated destructive paths
1. Your own or authorized data only. This is privacy tooling in the `shred` / `sdelete` / BleachBit / VeraCrypt tradition, for protecting data you own, not for evading lawful process or destroying someone else's data.
2. Scope every claim. Never say a plain "unrecoverable." On SSD, flash, and copy-on-write filesystems, a file overwrite is best-effort, so say that. Crypto-erase is the reliable guarantee; prefer it.
3. Confirm and double-gate. Real execution has to require an explicit target confirmation, default to doing nothing, check the target is what the user meant (not a system or mounted-in-use path), and back up or refuse when it's ambiguous. No silent or automatic destruction.
4. Lean on proven tools (sdelete, cipher, shred, blkdiscard, hdparm, nvme, cryptsetup) instead of hand-rolling raw disk overwrite; they already handle the resident-file and firmware-sanitize edge cases.
5. Verify, don't trust. Firmware sanitize commands have known bugs (FAST'11), so check that the erase actually happened rather than assuming it did.
6. Keep Dead Man's Switch integration separate and gated. Before committing a change to a destructive operation, get the owner's approval for the patch and validate it on a designated spare board. Never push changes automatically.
7. Keep personal information and secrets out of commits.

## Self-cleaning uninstaller (design only)
Secure Delete has no self-cleaning uninstaller. The proposed helper would erase the app's files and itself after the app exits. Implementing or running that helper requires explicit authorization.
