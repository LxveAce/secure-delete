//! Secure deletion and a per-file crypto-erase vault.
//!
//! An SSD can redirect a write and leave the original bytes in flash.
//! The vault encrypts each file with its own key. Its guarantees depend on
//! whether copies of the key survive. See [`vault`] for the limits.
pub mod crypto;
pub mod detect;
mod fill;
pub mod freespace;
pub mod install;
pub mod keyroot;
mod macos;
pub mod overwrite;
pub mod sanitize;
pub mod status;
pub mod vault;

pub use vault::Vault;
