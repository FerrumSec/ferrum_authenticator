//! `ferrum_ffi` — the UniFFI interface surface for Ferrum Authenticator.
//!
//! This crate is the *only* typed API the iOS and Android shells call into
//! the Rust core (see `CLAUDE.md`'s "Planned architecture" and the PRD's
//! "Interface sketch"). Keep this surface small: it should expose typed,
//! synchronous, side-effect-free functions backed by the `otp`, `uri`,
//! `vault`, `crypto`, and `import` crates — never raw internal types from
//! those crates that a shell has no legitimate use for.
//!
//! Sprint S0 only proves the UniFFI plumbing end-to-end with a trivial
//! function; `parse_otpauth`, `generate`, `open_vault`, `seal_vault`,
//! `export_vault`, and `import_file` land in later sprints as their backing
//! crates are implemented.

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
