//! `ferrum_ffi` — the UniFFI interface surface for Ferrum Authenticator.
//!
//! This crate is the *only* typed API the iOS and Android shells call into
//! the Rust core (see `CLAUDE.md`'s "Planned architecture" and the PRD's
//! "Interface sketch"). Keep this surface small: it should expose typed,
//! synchronous, side-effect-free functions backed by the `otp`, `uri`,
//! `vault`, `crypto`, and `import` crates — never raw internal types from
//! those crates that a shell has no legitimate use for.
//!
//! Sprint S0 only proved the UniFFI plumbing end-to-end with a trivial
//! function. Sprint S3 adds the real surface the shell MVP needs:
//!
//! - [`parse_otpauth`] / [`validate_manual_entry`] (`entry` module) — the
//!   Add-by-QR and Add-by-hand paths, both producing an [`FfiEntryDraft`]
//!   for the Confirm-entry screen.
//! - [`generate`] (`codegen` module) — the PRD's `generate(entry,
//!   unix_time) -> Code` sketch, for the Code list screen.
//! - [`VaultHandle`] (`vault_handle` module) — a stateful, per-session
//!   object wrapping `vault::open_vault`/`vault::seal_vault` so entries
//!   persist across app restarts.
//!
//! `export_vault` and `import_file` are not part of this surface yet —
//! those are later sprints' jobs (export/passphrase flows, and the
//! `import` crate's third-party formats), per `docs/SPRINTPLAN.md`.

mod codegen;
mod entry;
mod vault_handle;

pub use codegen::{generate, FfiCode, FfiCodeParams, FfiOtpError};
pub use entry::{
    parse_otpauth, validate_manual_entry, FfiAlgorithm, FfiEntry, FfiEntryDraft, FfiOtpType,
    FfiParseError,
};
pub use vault_handle::{FfiVaultError, VaultHandle};

uniffi::setup_scaffolding!();

/// Returns this crate's version string (`CARGO_PKG_VERSION`).
///
/// This is not a product feature — it exists solely to prove that a Rust
/// function defined here is callable through UniFFI from both Swift and
/// Kotlin. Real functionality is added in later sprints per
/// `docs/SPRINTPLAN.md`.
#[uniffi::export]
pub fn ferrum_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ferrum_version_matches_cargo_pkg_version() {
        assert_eq!(ferrum_version(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn ferrum_version_is_not_empty() {
        assert!(!ferrum_version().is_empty());
    }
}
