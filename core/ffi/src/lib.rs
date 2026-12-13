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
//! Sprint S5 added `.ferrumvault` export/import and two third-party import
//! flows, all as further [`VaultHandle`] methods (`export_to_passphrase`,
//! `import_ferrumvault`, `import_google_migration`,
//! `import_plain_otpauth_list`), plus [`passphrase_strength`] and the
//! result types in the `import_export` module.
//!
//! Sprint S6 adds CXF 1.0 and the Aegis/2FAS/Ente/Proton Authenticator
//! importers (`import_cxf`, `import_aegis`, `import_twofas`,
//! `import_proton`, `import_ente`), and plaintext export as either an
//! `otpauth://` list or a CXF file (`export_otpauth_list`, `export_cxf`) —
//! deliberately *not* passphrase-protected, unlike `export_to_passphrase`;
//! see those two methods' doc comments for the shell's re-authentication
//! and warning responsibility.
//!
//! An import does not guess when the file holds something the vault
//! already has — the same entry, or the same account under another `id` —
//! with something the vault's has not got: it asks (the owner's decisions
//! of 2026-12-12; what "has not got" means was chosen while implementing
//! them — `FORMAT.md` §10). Every
//! `import_*` method either carries the import out or returns the accounts
//! to ask about ([`FfiImportOutcome`]), having changed nothing, and
//! [`VaultHandle`]'s `resolve_import` / `cancel_import` finish it.
//! `entries_blocking_export` names the accounts that keep a vault from
//! being exported.
//!
//! [`VaultHandle`]'s `lock` is what a shell calls when the app locks: it
//! wipes the vault key and every seed the handle holds, and every later
//! call on that handle fails with [`FfiVaultError`]'s `Locked`. What the
//! core wipes from memory, and what it cannot, is listed in
//! `core/README.md`.

mod codegen;
mod entry;
mod import_export;
mod vault_handle;

pub use codegen::{generate, FfiCode, FfiCodeParams, FfiOtpError};
pub use entry::{
    parse_otpauth, validate_manual_entry, FfiAlgorithm, FfiEntry, FfiEntryDraft, FfiOtpType,
    FfiParseError,
};
pub use import_export::{
    passphrase_strength, FfiBadLine, FfiConflictChoice, FfiConflictField, FfiConflictSettings,
    FfiCxfExportResult, FfiExportBlockReason, FfiExportBlocker, FfiFerrumVaultImportResult,
    FfiGoogleMigrationImportResult, FfiImportConflict, FfiImportForecast, FfiImportOutcome,
    FfiImportWarning, FfiMergeReport, FfiPassphraseStrength, FfiPlainListImportResult,
    FfiThirdPartyImportResult,
};
pub use vault_handle::{FfiVaultError, VaultHandle};

uniffi::setup_scaffolding!();

/// What `{:?}` shows in the place of a seed, a key or a plain-text export
/// in one of this crate's records. Those records hold such values as plain
/// `String`s and byte vectors — that is how they cross to the shell — so
/// each has a hand-written `Debug` that prints this instead.
pub(crate) struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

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
