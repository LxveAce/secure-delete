# Credits

Thanks to the RustCrypto developers for the libraries that protect files and keys,
and to the people behind the Rust crates and test tools below.

## Direct dependencies

These are the crates in [Cargo.toml](Cargo.toml). Each offers a choice of MIT or Apache-2.0.

| Project | Author or project team | What Secure Delete uses |
|---|---|---|
| RustCrypto | RustCrypto developers | `aes-gcm`, `argon2`, `hkdf`, `sha2` and `zeroize` for encryption, key derivation, hashing and clearing key buffers |
| clap | clap contributors | Command-line options |
| getrandom | Rand Project developers | Random bytes |
| Serde | Erick Tryzelaar, David Tolnay and contributors | `serde` and `serde_json` for structured data |
| base64 | Marshall Pierce and contributors | Binary data in text records |
| anyhow | David Tolnay | Error handling |

## Libraries those crates use

[Cargo.lock](Cargo.lock) records the versions. Thanks to the teams and maintainers
below for the libraries that support those dependencies. Some are platform specific.

| Upstream project or maintainer | Crates | License |
|---|---|---|
| RustCrypto | aead, aes, base64ct, blake2, block-buffer, cipher, cpufeatures, crypto-common, ctr, digest, ghash, hmac, inout, opaque-debug, password-hash, polyval, universal-hash, zeroize_derive | MIT or Apache-2.0 |
| Rust CLI | anstyle | MIT or Apache-2.0 |
| clap | clap_builder, clap_derive, clap_lex | MIT or Apache-2.0 |
| Rust project | cfg-if, libc | MIT or Apache-2.0 |
| Rand Project | rand_core | MIT or Apache-2.0 |
| Serde | serde_core, serde_derive | MIT or Apache-2.0 |
| David Tolnay | itoa, proc-macro2, quote, syn | MIT or Apache-2.0 |
| David Tolnay | unicode-ident | MIT or Apache-2.0, plus Unicode-3.0 |
| David Tolnay | zmij | MIT |
| fizyk20 | generic-array | MIT |
| withoutboats | heck | MIT or Apache-2.0 |
| BurntSushi | memchr | Unlicense or MIT |
| Dalek Cryptography | subtle | BSD-3-Clause |
| paholg | typenum | MIT or Apache-2.0 |
| Sergio Benitez | version_check | MIT or Apache-2.0 |
| Bytecode Alliance | wasi | Apache-2.0 with LLVM exception, Apache-2.0 or MIT |

## Linux testing

Thanks to the tpm2-software project for tpm2-tools (BSD-3-Clause) and the
tpm2-abrmd resource manager (BSD-2-Clause). CI uses Stefan Berger's swtpm
(BSD-3-Clause) to test against a software TPM.
