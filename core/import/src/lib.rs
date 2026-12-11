//! Third-party export format importers.
//!
//! Sprint S5 added the two non-Ferrum formats FR-IM-2/FR-IM-3 need: Google
//! Authenticator's `otpauth-migration://` export batches, and a plain
//! `otpauth://` list (one URI per line). Sprint S6 adds CXF 1.0 JSON
//! (FR-IM-4) and the Aegis, 2FAS, Ente Auth, and Proton Authenticator
//! plaintext exports (FR-IM-5).
//!
//! Every importer in this crate is synchronous and side-effect free: it
//! never touches disk, the clock, or the network (invariant I1) and never
//! merges into an existing vault itself — it produces a plain list of
//! fresh [`vault::Entry`] values (always with a brand-new `id`, per
//! `FORMAT.md`'s merge rule 4) and hands the merge decision to
//! `vault::merge_entries`, called by the caller (`ffi`).
//!
//! **A shared discipline across every module here (invariant I2), carried
//! over from S5's `plain_list::BadLine`:** a record/line/credential can fail
//! for a reason that comes *after* its secret was already successfully
//! decoded (an out-of-range digit count, an unsupported algorithm, a
//! disallowed credential type). Every "this didn't import, here's why" type
//! in this crate — [`ImportWarning`] and `plain_list::BadLine` alike — must
//! never carry the offending record's secret in its `reason` text, even
//! though nothing currently renders that text anywhere but an import result
//! screen. Only a secret's *presence* (as an opaque, successfully-imported
//! [`vault::Entry`]) is allowed to cross this boundary; its text never rides
//! along inside a diagnostic.
//!
//! **A second shared discipline: every entry an importer produces has an
//! empty [`vault::Entry::ext`].** An importer reads the fields it maps and
//! ignores every other key on the source record; it never copies a key it
//! doesn't recognise into `ext`. `ext` is flattened into the same JSON
//! object as the entry's own fields and exists only so that *Ferrum's own*
//! format can grow (I9) — a third-party key copied into it that is named
//! like an entry field (today's, or one a later version adds) is written
//! next to or in place of the real field, and the vault either can never be
//! opened again or opens with a field the entry never had. Four importers
//! here did exactly that until 2026-12-11. `vault`'s seal path now refuses
//! to write such a key and `ffi` reads every vault back before writing it,
//! but neither is a licence to put anything in `ext` here:
//! `tests/import_seal_roundtrip.rs` and the `import_roundtrip` fuzz target
//! hold every importer to "what you return must survive seal -> open,
//! unchanged".

pub mod aegis;
pub mod cxf;
pub mod ente;
pub mod google_migration;
pub mod plain_list;
mod protobuf;
pub mod proton;
pub mod twofas;

pub use aegis::{parse_aegis_export, AegisBatch, AegisError};
pub use cxf::{parse_cxf, write_cxf, CxfBatch, CxfError, CxfExport};
pub use ente::{parse_ente_export, EnteBatch, EnteError};
pub use google_migration::{parse_migration_uri, GoogleMigrationBatch, GoogleMigrationError};
pub use plain_list::{parse_plain_otpauth_list, BadLine, PlainListBatch, PlainListError};
pub use proton::{parse_proton_export, ProtonBatch, ProtonError};
pub use twofas::{parse_twofas_export, TwoFasBatch, TwoFasError};

/// The limits every importer here holds its input to — the same two
/// numbers `vault::open_vault_with_passphrase` applies to a `.ferrumvault`
/// file, so "an import" means one thing across the core (owner's decision,
/// 2026-12-11): at most 8 MiB of input, yielding at most 5,000 accounts.
pub use vault::{MAX_IMPORT_BYTES, MAX_IMPORT_ENTRIES};

/// Why an importer refused its input outright. Every importer checks these
/// itself, so they hold for any caller (the `ffi` crate, a fuzz target, a
/// test) rather than depending on one of them remembering to.
///
/// - The **size** is checked before the input is parsed at all.
/// - The **counts** are checked as records are read, so an importer stops
///   at the first record past a limit instead of building a result it is
///   about to throw away — and always before anything is handed back to be
///   merged into a vault.
///
/// `TooManyUnusable` bounds the other list an importer returns — bad lines,
/// skipped records — to the same number as the accounts. Without it the
/// account limit alone would not bound the result: 8 MiB of two-character
/// lines is four million bad-line records, each with its reason text.
///
/// The messages are fixed text. Nothing from the input is ever quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportLimit {
    /// More than [`MAX_IMPORT_BYTES`] of input.
    #[error("{}", vault::IMPORT_TOO_LARGE)]
    TooLarge,
    /// More than [`MAX_IMPORT_ENTRIES`] accounts.
    #[error("{}", vault::IMPORT_TOO_MANY_ENTRIES)]
    TooManyAccounts,
    /// More than [`MAX_IMPORT_ENTRIES`] lines or records that could not be
    /// turned into an account.
    #[error("the import holds more than 5,000 lines or records that could not be used")]
    TooManyUnusable,
}

impl ImportLimit {
    /// The first thing every importer does with its input.
    pub(crate) fn check_size(input_len: usize) -> Result<(), ImportLimit> {
        if input_len > MAX_IMPORT_BYTES {
            Err(ImportLimit::TooLarge)
        } else {
            Ok(())
        }
    }

    /// Called before an importer keeps one more account: `kept` is how many
    /// it holds already.
    pub(crate) fn room_for_account(kept: usize) -> Result<(), ImportLimit> {
        if kept >= MAX_IMPORT_ENTRIES {
            Err(ImportLimit::TooManyAccounts)
        } else {
            Ok(())
        }
    }

    /// Called before an importer keeps one more bad line or skipped
    /// record: `kept` is how many it holds already.
    pub(crate) fn room_for_unusable(kept: usize) -> Result<(), ImportLimit> {
        if kept >= MAX_IMPORT_ENTRIES {
            Err(ImportLimit::TooManyUnusable)
        } else {
            Ok(())
        }
    }
}

/// Parses another app's export — JSON, with every account's seed in it —
/// into a tree that is wiped when the importer is done with it
/// ([`vault::SecretJson`]: every string in it is overwritten when it is
/// dropped, on success and on every error path alike). The JSON importers
/// all read their input through this, and take what they need out of the
/// tree by reference; none of them holds a second, plain copy of it.
///
/// The error is the parser's own message, as before.
pub(crate) fn read_secret_json(text: &str) -> Result<vault::SecretJson, String> {
    serde_json::from_str::<vault::SecretJson>(text).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    /// Compiles only while the JSON importers' one way of reading a file
    /// gives back the tree type that is wiped when it is dropped
    /// (`vault::SecretJson`, whose wiping is tested in `vault`).
    #[test]
    fn another_apps_export_is_parsed_into_a_tree_that_is_wiped_when_dropped() {
        let tree: vault::SecretJson = super::read_secret_json(r#"{"entries":[{"secret":"JBSWY3DPEHPK3PXP"}]}"#).unwrap();
        assert_eq!(tree.expose()["entries"][0]["secret"], "JBSWY3DPEHPK3PXP");
        assert_eq!(format!("{tree:?}"), "SecretJson(..)");

        // The parser's message, unchanged, for text that is not JSON.
        let error = super::read_secret_json("{ not json").unwrap_err();
        assert_eq!(error, serde_json::from_str::<serde_json::Value>("{ not json").unwrap_err().to_string());
    }
}

/// One record (an entry, a credential, a service — whatever the source
/// format calls it) that didn't become a [`vault::Entry`], with enough
/// context to show *why* on an import result screen, without ever carrying
/// the record's own secret (see this module's doc comment).
///
/// Shared by [`cxf`], [`aegis`], [`twofas`], and [`proton`] — the four
/// formats here whose records can fail *individually* while the rest of the
/// file still imports (mirroring `plain_list::BadLine`'s one-bad-line-
/// doesn't-fail-the-batch design). `ente`'s plaintext format reuses
/// `plain_list::BadLine` directly instead, since it genuinely is the same
/// one-`otpauth://`-URI-per-line wire format, not a new shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportWarning {
    /// Where this record was found (e.g. `"item 2 (\"Work email\")"`,
    /// `"entry 3"`, `"service 1"`) — never the record's own secret.
    pub context: String,
    /// A specific reason the record was skipped — may echo a non-secret
    /// value (a digit count, an algorithm name, a credential type), but
    /// never the record's `secret`.
    pub reason: String,
}
