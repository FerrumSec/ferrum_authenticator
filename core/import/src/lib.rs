//! Third-party export format importers.
//!
//! Sprint S5 adds the two non-Ferrum formats FR-IM-2/FR-IM-3 need: Google
//! Authenticator's `otpauth-migration://` export batches, and a plain
//! `otpauth://` list (one URI per line). Aegis, 2FAS, Ente Auth, Proton
//! Authenticator, and CXF 1.0 are S6's job (`docs/SPRINTPLAN.md`) — not
//! implemented here yet.
//!
//! Every importer in this crate is synchronous and side-effect free: it
//! never touches disk, the clock, or the network (invariant I1) and never
//! merges into an existing vault itself — it produces a plain list of
//! fresh [`vault::Entry`] values (always with a brand-new `id`, per
//! `FORMAT.md`'s merge rule 4) and hands the merge decision to
//! `vault::merge_entries`, called by the caller (`ffi`).

pub mod google_migration;
pub mod plain_list;
mod protobuf;

pub use google_migration::{parse_migration_uri, GoogleMigrationBatch, GoogleMigrationError};
pub use plain_list::{parse_plain_otpauth_list, BadLine, PlainListBatch};
