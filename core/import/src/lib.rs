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
pub use plain_list::{parse_plain_otpauth_list, BadLine, PlainListBatch};
pub use proton::{parse_proton_export, ProtonBatch, ProtonError};
pub use twofas::{parse_twofas_export, TwoFasBatch, TwoFasError};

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
