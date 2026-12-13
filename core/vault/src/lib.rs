//! The vault entry model, the on-disk file format (shared by the on-device
//! vault and the `.ferrumvault` export file), and merge rules on import.
//!
//! This crate is synchronous and side-effect free — it never touches disk
//! or a platform key store itself; callers (ultimately the `ffi` crate and
//! the shells) read/write the bytes this crate produces/consumes. All
//! encryption is delegated to the `crypto` crate (invariant I4: only
//! reviewed primitives live there, not re-implemented here).
//!
//! See `FORMAT.md` at the repository root for the frozen, authoritative
//! specification this module implements byte-for-byte. The constants and
//! comments below exist to keep the code honest against that document, not
//! to replace it.
//!
//! # What one vault file holds
//!
//! [`open_vault`] returns everything in a file as a [`VaultContents`], and
//! [`seal_vault`] writes one back. Besides the vault's id there are three
//! things in it:
//!
//! - **the live entries** ([`Entry`]) — the accounts;
//! - **the tombstones** ([`Tombstone`]) — for each deleted account, its
//!   `id` and when it was deleted, and nothing else. A deleted account's
//!   secret, names, note and parameters are gone the moment it is deleted
//!   (`FORMAT.md` §3a, decided 2026-12-11);
//! - **what this version does not understand** ([`Carried`]) — fields a
//!   later version put in the file at the top level, inside a slot, as a
//!   slot of a type unknown here, or at the top of the payload. They are
//!   read, held and written back untouched, so that opening and saving a
//!   vault with this version loses nothing a later version stored in it
//!   (invariant I9). Each entry keeps its own unknown fields in
//!   [`Entry::ext`].
//!
//! There is deliberately no way to open a vault and get *only* its entries:
//! a caller that re-sealed from such a list would drop the rest, which is
//! exactly what this crate did until 2026-12-11.
//!
//! # Secrets in memory
//!
//! An entry's seed is a [`SecretString`] ([`Entry::secret`]): it is
//! overwritten when the entry is dropped — when the vault it is in is
//! dropped, when the entry is deleted, when it is replaced — and it is not
//! shown by `{:?}`. The other places a seed passes through in this crate
//! are wiped when the call that made them ends:
//!
//! - the decrypted payload ([`open_vault`], [`open_vault_with_passphrase`]);
//! - the fields of each `entries` element as they were read, before they
//!   become an [`Entry`] or a [`Tombstone`] — which is where the secret of
//!   a deleted entry in a file from before 2026-12-11 ends;
//! - the payload as it is serialized for sealing ([`seal_vault`],
//!   [`seal_vault_for_export`]), which is written into a buffer of exactly
//!   its final size rather than one that grows;
//! - the copy of each entry the seal path makes, and an export's key.
//!
//! **Not wiped**: an entry's issuer, account and note, and anything in
//! [`Entry::ext`] or [`Carried`] — names and unknown fields are not seeds.
//! And nothing here can reach a copy `serde_json` makes while it parses
//! (a string written with `\u` escapes is unescaped in a buffer of its
//! own).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
pub use crypto::{SecretBytes, SecretString};
use crypto::Zeroize as _;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use uuid::Uuid;

/// The file format's name tag (`FORMAT.md`'s `"format"` field). Every file
/// this crate writes uses exactly this string; a reader that sees anything
/// else rejects the file as foreign/corrupt.
pub const FORMAT_NAME: &str = "ferrum-vault";

/// The only format version this build knows how to read or write. Readers
/// reject any other value outright (`FORMAT.md`'s forward-compatibility
/// rule, invariant I9) rather than guessing at a newer or older layout.
pub const CURRENT_VERSION: u32 = 1;

/// The cipher name this build writes and the only one it accepts on read.
pub const CIPHER_NAME: &str = "xchacha20-poly1305";

/// The payload document's own schema number (`{"schema": 1, "entries": [...]}`),
/// independent of the outer file's `version` so the entries list can gain
/// fields without bumping the whole file format.
pub const PAYLOAD_SCHEMA: u32 = 1;

// ---------------------------------------------------------------------
// Limits on what an import will read (`FORMAT.md` §10, 2026-12-11)
// ---------------------------------------------------------------------
//
// An imported file comes from outside the app and is read before anything
// in it has been authenticated, so the work it can demand is bounded here.
// These apply to *imports* — [`open_vault_with_passphrase`] in this crate
// and every importer in the `import` crate, which uses these same two
// constants. They do not apply to [`open_vault`]: the on-device vault is
// the user's own data and is never refused for its size.
//
// The third limit of that decision, the ceiling on a passphrase slot's
// Argon2id parameters, lives with the key derivation it protects:
// `crypto::Argon2Params::check_limits`.
//
// [`seal_vault_for_export`] holds what it writes to the same two limits, so
// that this version never produces a backup its own import would refuse.

/// The largest file an import reads, in bytes: 8 MiB. Checked before the
/// file is parsed at all.
pub const MAX_IMPORT_BYTES: usize = 8 * 1024 * 1024;

/// The most accounts one import may yield. Checked before anything is
/// merged into the vault. For a `.ferrumvault` file this counts the live
/// entries in the payload; tombstones are not accounts, an import ignores
/// them, and they are not counted.
pub const MAX_IMPORT_ENTRIES: usize = 5_000;

/// The one message for an import over [`MAX_IMPORT_BYTES`]. Fixed text,
/// like the others below: nothing from the file is ever quoted in them.
pub const IMPORT_TOO_LARGE: &str = "the import is larger than the 8 MiB limit";

/// The one message for an import over [`MAX_IMPORT_ENTRIES`].
pub const IMPORT_TOO_MANY_ENTRIES: &str = "the import holds more than the limit of 5,000 accounts";

/// The one message for a passphrase slot whose Argon2id parameters the
/// `crypto` crate refuses to derive a key with.
pub const IMPORT_KDF_PARAMS_REFUSED: &str =
    "the file's passphrase slot asks for Argon2id parameters this app does not accept";

/// The most unknown data one account may bring with it into a vault through
/// an import: 64 KiB, measured by [`unknown_fields_size`] (owner's decision,
/// 2026-12-11; `FORMAT.md` §6 rule 7). An account over it is skipped and
/// reported, never imported with the data dropped.
///
/// Unknown fields are kept on import so that an account exported by a later
/// version loses nothing by passing through this one. Without a bound, one
/// account carrying megabytes of them made every later save megabytes
/// longer and the vault impossible to export.
pub const MAX_IMPORT_ENTRY_UNKNOWN_BYTES: usize = 64 * 1024;

/// The most characters an entry's `issuer` may have (owner's decision,
/// 2026-12-11; `FORMAT.md` §3a). See [`TextField`] for what a character is.
pub const MAX_ISSUER_CHARS: usize = 255;

/// The most characters an entry's `account` may have.
pub const MAX_ACCOUNT_CHARS: usize = 255;

/// The most characters an entry's `note` may have.
pub const MAX_NOTE_CHARS: usize = 4_096;

/// The most characters an entry's `secret` may have, as it is stored
/// (owner's decision, 2026-12-11; `FORMAT.md` §3a): 1,024 — which is the
/// canonical Base32 spelling of exactly [`MAX_SECRET_BYTES`] bytes.
pub const MAX_SECRET_CHARS: usize = 1_024;

/// The longest secret, decoded, that fits in [`MAX_SECRET_CHARS`]: 640
/// bytes (1,024 characters of 5 bits each). The limit as it applies to a
/// secret that is in hand as bytes and will be stored in its canonical
/// spelling — from a link, a typed entry, a migration code.
pub const MAX_SECRET_BYTES: usize = 640;

/// One of the four fields of an entry that hold text and have a length
/// limit (`FORMAT.md` §3a): `issuer` and `account` 255 characters, `note`
/// 4,096, `secret` 1,024.
///
/// **A character is one Unicode scalar value of the text as it is
/// stored** — what Rust's `str::chars` counts. Nothing is normalised or
/// trimmed first, and it is not bytes, UTF-16 units or what a person would
/// call a letter: `é` written as one code point is 1 and written as `e`
/// with a combining accent is 2; an emoji made of several joined code
/// points counts each of them.
///
/// The limits hold wherever an entry is made or changed — a link, a typed
/// entry, an edit, every import — and nowhere is a longer text shortened to
/// fit: it is refused, or the entry it is in is skipped. They are not
/// applied when the on-device vault is opened or saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextField {
    Issuer,
    Account,
    Note,
    /// The secret's Base32 text, as stored — spaces, lower case and
    /// padding included, if it was stored with any.
    Secret,
}

impl TextField {
    /// The most characters this field may have.
    pub const fn limit(self) -> usize {
        match self {
            TextField::Issuer => MAX_ISSUER_CHARS,
            TextField::Account => MAX_ACCOUNT_CHARS,
            TextField::Note => MAX_NOTE_CHARS,
            TextField::Secret => MAX_SECRET_CHARS,
        }
    }

    /// The one message for a value of this field over its limit. Fixed
    /// text: nothing of the value is in it.
    pub const fn too_long(self) -> &'static str {
        match self {
            TextField::Issuer => "the issuer is longer than 255 characters",
            TextField::Account => "the account name is longer than 255 characters",
            TextField::Note => "the note is longer than 4,096 characters",
            TextField::Secret => "the secret is longer than 1,024 Base32 characters (640 bytes)",
        }
    }

    /// Whether `text` has more characters than this field may.
    pub fn is_too_long(self, text: &str) -> bool {
        // A scalar value is at least one byte, so a text of no more bytes
        // than the limit is within it without being counted; and counting
        // stops one past the limit, however long the text is.
        text.len() > self.limit() && text.chars().nth(self.limit()).is_some()
    }
}

/// Which of an entry's three text fields, if any, is over its limit — the
/// first of issuer, account, note.
pub fn text_field_over_limit(issuer: Option<&str>, account: &str, note: Option<&str>) -> Option<TextField> {
    [(TextField::Issuer, issuer), (TextField::Account, Some(account)), (TextField::Note, note)]
        .into_iter()
        .find(|(field, text)| text.is_some_and(|text| field.is_too_long(text)))
        .map(|(field, _)| field)
}

/// The limits as they apply to an entry that is not built yet: its names as
/// they will be stored, and its secret as the bytes it decodes to (it will
/// be stored in its canonical spelling, of which [`MAX_SECRET_BYTES`] bytes
/// are exactly [`MAX_SECRET_CHARS`] characters). The first of issuer,
/// account, secret that is over its limit.
pub fn draft_over_limit(issuer: Option<&str>, account: &str, secret: &[u8]) -> Option<TextField> {
    text_field_over_limit(issuer, account, None)
        .or_else(|| (secret.len() > MAX_SECRET_BYTES).then_some(TextField::Secret))
}

/// The one message for an export refused because one of its accounts has a
/// text field over its limit ([`TextField`]). Nothing this version does can
/// make one; a vault written before the limits existed, or by a later
/// version with higher ones, can hold it.
pub const EXPORT_ENTRY_TEXT_TOO_LONG: &str =
    "an account in the vault has an issuer or a name longer than 255 characters, a note longer than 4,096 \
     or a secret longer than 1,024, which a backup file may not hold; shorten it (or, for a secret, remove \
     the account) and export again";

/// What every number counts as in [`unknown_fields_size`]: the longest text
/// this implementation ever writes for one (`-2.2250738585072014e-308`).
pub const UNKNOWN_FIELD_NUMBER_SIZE: usize = 24;

/// The one message for an export refused because one of its accounts holds
/// more unknown data than an import accepts
/// ([`MAX_IMPORT_ENTRY_UNKNOWN_BYTES`]). Nothing this version does can put
/// that much on an account; a vault last saved by a later version can hold
/// it, and is that version's to export.
pub const EXPORT_ENTRY_UNKNOWN_FIELDS_TOO_LARGE: &str =
    "an account in the vault carries more unrecognised data (over 64 KiB) than a backup file may hold; \
     export it with the version of the app that stored that data";

/// What [`ExportKey::seal`] reports when a freshly sealed export does not
/// read back as the vault it was made from. A fixed text on purpose: the
/// cause could quote what is in the payload.
pub const EXPORT_VERIFICATION_FAILED: &str =
    "the newly made backup file did not read back correctly; no file was produced";

/// The one message for an export refused because the vault holds more
/// accounts than an import accepts ([`MAX_IMPORT_ENTRIES`]).
pub const EXPORT_TOO_MANY_ENTRIES: &str =
    "the vault holds more than the 5,000 accounts a backup file may hold; it cannot be exported as one";

/// The one message for an export refused because the sealed file would be
/// larger than an import accepts ([`MAX_IMPORT_BYTES`]).
pub const EXPORT_TOO_LARGE: &str = "the backup file would be larger than the 8 MiB an import accepts";

/// The one message for a payload that decrypted but is not a valid entries
/// document. Fixed on purpose: the parser's own text for such a failure can
/// quote a field's value, and the payload's values are the user's secrets
/// (I2).
pub const PAYLOAD_MALFORMED: &str = "the decrypted payload is not a valid entries document";

/// How long a tombstone is kept: 90 days (`FORMAT.md` §3a). See
/// [`VaultContents::purge_expired_tombstones`].
pub const TOMBSTONE_RETENTION_SECS: i64 = 90 * 24 * 60 * 60;

/// The largest number read out of a file that an error repeats exactly;
/// anything larger is reported as this. The same rule, and the same
/// number, as `uri::REPORTED_NUMBER_CAP` (the two crates do not depend on
/// one another; `ffi`'s tests check that they agree): a long enough run of
/// digits in a file that is not a vault could be somebody's secret.
pub const REPORTED_NUMBER_CAP: u32 = 100_000;

/// What is said of text that is not the JSON it should be: the kind of
/// problem and where it is — never the parser's own message. `serde_json`
/// describes a value of the wrong type by quoting it (`invalid type: string
/// "…", expected a sequence`), and the files this is used on — another
/// app's export, whatever the user picked as a backup — are full of seeds.
///
/// A line and a column say where, not what; they are kept.
pub fn json_fault(error: &serde_json::Error) -> String {
    use serde_json::error::Category;

    let kind = match error.classify() {
        Category::Syntax => "it is not valid JSON",
        Category::Eof => "it ends before its JSON does",
        Category::Data => "its JSON does not have the expected structure",
        Category::Io => "it could not be read",
    };
    format!("{kind} (line {}, column {})", error.line(), error.column())
}

/// Everything that can go wrong opening or sealing a vault file. Decryption
/// failures are deliberately coarse (`Tampered`/`WrongPassphrase` never say
/// *which* byte or field was wrong) — see `crypto::CryptoError` for why.
///
/// **No variant carries anything read from the file.** A file handed to
/// this crate need not be a vault at all — it is whatever the user picked —
/// so what it says its `format` or `cipher` is, and what a parser has to
/// say about it, are not repeated. `Malformed` and `Kdf` hold text written
/// in this crate (with, at most, a line and a column); the version is a
/// number bounded by [`REPORTED_NUMBER_CAP`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("malformed vault file: {0}")]
    Malformed(String),
    #[error("unsupported vault format (expected {FORMAT_NAME:?})")]
    UnsupportedFormat,
    #[error(
        "unsupported vault version {}{} (this build only reads version {CURRENT_VERSION})",
        .0,
        if *.0 >= REPORTED_NUMBER_CAP { " or more" } else { "" }
    )]
    UnsupportedVersion(u32),
    #[error("unsupported cipher (expected {CIPHER_NAME:?})")]
    UnsupportedCipher,
    /// The payload decrypted and authenticated, and says it is laid out to
    /// a `schema` other than [`PAYLOAD_SCHEMA`] — or does not say `schema`
    /// as a whole number at all. Like an unknown `version`, it is refused
    /// rather than guessed at: a later version of the app wrote it.
    ///
    /// The number is the schema the payload gave, bounded by
    /// [`REPORTED_NUMBER_CAP`]; `0` when it gave none or something that is
    /// not a whole number.
    #[error(
        "unsupported payload schema {}{} (this build only reads schema {PAYLOAD_SCHEMA})",
        .0,
        if *.0 >= REPORTED_NUMBER_CAP { " or more" } else { "" }
    )]
    UnsupportedSchema(u32),
    #[error("vault file has no passphrase slot")]
    NoPassphraseSlot,
    #[error("vault file failed to authenticate (corrupted, tampered, or wrong key)")]
    Tampered,
    #[error("wrong passphrase, or the export file is corrupted")]
    WrongPassphrase,
    #[error("key derivation failed: {0}")]
    Kdf(String),
}

// ---------------------------------------------------------------------
// Entry model
// ---------------------------------------------------------------------

/// Which RFC the entry's code generation follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryType {
    Totp,
    Hotp,
}

/// The HMAC hash algorithm backing the code. Default `SHA1` (`FORMAT.md`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Algorithm {
    #[serde(rename = "SHA1")]
    #[default]
    Sha1,
    #[serde(rename = "SHA256")]
    Sha256,
    #[serde(rename = "SHA512")]
    Sha512,
}

fn default_digits() -> u32 {
    6
}

/// Every JSON key an element of the payload's `entries` array can carry
/// with a meaning of its own: the names in `FORMAT.md` §3a's entry table —
/// the fields [`Entry`] itself serializes, in the same order as the
/// struct's fields below, and `deleted_at`, which marks a [`Tombstone`].
///
/// [`Entry::ext`] is flattened into the same JSON object as these fields,
/// so an `ext` key with one of these names would be written *alongside* the
/// real field (or, for an optional field that is `None` and therefore
/// skipped, *instead of* it). Either way the vault is damaged the moment it
/// is written: a duplicated key or a wrongly typed value makes the next
/// [`open_vault`] fail outright, so the file can never be opened again, and
/// a correctly typed value is worse still — it opens, with a field the
/// entry never had. The worst of these is `deleted_at`: an `ext` key of
/// that name would turn a live entry into a tombstone at the next open, and
/// everything else about the entry would be discarded.
///
/// These names are therefore reserved. The seal path
/// ([`seal_vault`]/[`seal_vault_for_export`]) removes them from every
/// entry's `ext` before serializing, so no caller can write such a payload
/// whatever it put in `ext`; the entry's real fields always win.
///
/// `reserved_entry_fields_are_exactly_the_keys_an_entries_element_can_carry`
/// (in this module's tests) fails if a field is added to [`Entry`] or
/// [`Tombstone`] without being added here.
pub const RESERVED_ENTRY_FIELDS: &[&str] = &[
    "id",
    "type",
    "issuer",
    "account",
    "secret",
    "algorithm",
    "digits",
    "period",
    "counter",
    "note",
    "favorite",
    "sort",
    "created_at",
    "updated_at",
    "deleted_at",
];

/// The seven top-level keys of a vault file (`FORMAT.md` §2): what
/// [`VaultFile`] itself serializes. A carried top-level field
/// ([`Carried::file_fields`]) with one of these names is never written —
/// the same guard as [`RESERVED_ENTRY_FIELDS`], one level up: written, it
/// would duplicate the real key and the file could not be opened again.
pub const RESERVED_FILE_FIELDS: &[&str] = &["format", "version", "vault_id", "slots", "cipher", "nonce", "payload"];

/// The two keys of the payload document this version writes itself
/// (`FORMAT.md` §3). A carried payload-level field
/// ([`Carried::payload_fields`]) with one of these names is never written.
pub const RESERVED_PAYLOAD_FIELDS: &[&str] = &["schema", "entries"];

/// The one key every slot object has that is not in [`Slot::fields`]
/// (`FORMAT.md` §4). A slot field with this name is never written: it
/// would duplicate the slot's real `type`.
pub const RESERVED_SLOT_FIELDS: &[&str] = &["type"];

/// One live vault entry — an account whose codes Ferrum can generate.
///
/// Field types and defaults follow `FORMAT.md`'s entry table exactly.
/// `ext` captures any JSON field this build doesn't recognize (via
/// `#[serde(flatten)]`) so a round trip through this struct never drops
/// data a newer or older version wrote — this is what makes invariant I9
/// possible for entries specifically (the file-level `version` check in
/// [`open_vault`]/[`open_vault_with_passphrase`] is the other half).
///
/// `ext` exists for *Ferrum's own* format evolving, and nothing else:
/// whatever [`open_vault`] read into it is written back unchanged. It is
/// not a place to keep fields from some other app's export — the `import`
/// crate's third-party importers leave it empty — and a key in it named
/// like one of this struct's own fields ([`RESERVED_ENTRY_FIELDS`]) is
/// never written.
///
/// There is no `deleted_at` here: an entry is live for as long as it
/// exists. Deleting it does not flag it — it replaces it with a
/// [`Tombstone`], and this struct, secret and all, is dropped.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub entry_type: EntryType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub account: String,
    /// Base32 text. Never editable after creation, never logged (I2):
    /// `{:?}` of an entry shows `Secret(..)` here. Overwritten when the
    /// entry is dropped.
    #[serde(with = "secret_text")]
    pub secret: SecretString,
    #[serde(default)]
    pub algorithm: Algorithm,
    #[serde(default = "default_digits")]
    pub digits: u32,
    /// TOTP only; `None` for HOTP entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<u64>,
    /// HOTP only; `None` for TOTP entries. Persisted so it survives an app
    /// kill — this crate just stores whatever the caller gives it, and
    /// never increments it itself (that stays the `ffi`/shell's call,
    /// mirroring `otp::next_hotp`'s explicit-counter design).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub sort: i64,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds: when the entry was last changed. Decides nothing
    /// between a vault and an imported file ([`prepare_import`]); of
    /// several entries a *file* holds under one `id` **with one secret**,
    /// the newest is the one considered.
    pub updated_at: i64,
    /// Unknown fields, preserved verbatim on a round trip (I9) — except a
    /// key named in [`RESERVED_ENTRY_FIELDS`], which is never written.
    #[serde(flatten)]
    pub ext: BTreeMap<String, JsonValue>,
}

impl Entry {
    /// Whether this entry and `other` are the same code generator: the
    /// same `type`, `secret` (as stored), `algorithm`, `digits`, `period`
    /// and `counter`. Two entries that differ in any of these show
    /// different codes, now or at the next step, and neither can stand in
    /// for the other; two that differ only in what they are called, or in
    /// anything else, cannot be told apart by the codes they show.
    pub fn shows_the_same_codes_as(&self, other: &Entry) -> bool {
        self.entry_type == other.entry_type
            && self.secret == other.secret
            && self.algorithm == other.algorithm
            && self.digits == other.digits
            && self.period == other.period
            && self.counter == other.counter
    }

    /// Which of this entry's text fields, if any, is longer than an entry
    /// may have ([`TextField`]) — the first of issuer, account, note,
    /// secret.
    pub fn text_field_over_limit(&self) -> Option<TextField> {
        text_field_over_limit(self.issuer.as_deref(), &self.account, self.note.as_deref())
            .or_else(|| TextField::Secret.is_too_long(self.secret.expose()).then_some(TextField::Secret))
    }

    /// Everything about this entry that keeps a vault holding it from being
    /// exported ([`ExportBlock`]): each text field over its limit, in the
    /// order issuer, account, note, secret, and then its unknown fields if
    /// they are over the cap. Nothing, for an entry this version made.
    ///
    /// Worked out as it is asked for, allocating nothing.
    pub fn export_blocks(&self) -> impl Iterator<Item = ExportBlock> + '_ {
        let texts = [
            (TextField::Issuer, self.issuer.as_deref()),
            (TextField::Account, Some(self.account.as_str())),
            (TextField::Note, self.note.as_deref()),
            (TextField::Secret, Some(self.secret.expose().as_str())),
        ];
        let too_long = texts
            .into_iter()
            .filter(|(field, text)| text.is_some_and(|text| field.is_too_long(text)))
            .map(|(field, _)| ExportBlock::TextTooLong(field));
        let too_much_unknown = std::iter::once(ExportBlock::UnknownFieldsTooLarge)
            .filter(|_| unknown_fields_size(&self.ext) > MAX_IMPORT_ENTRY_UNKNOWN_BYTES);
        too_long.chain(too_much_unknown)
    }
}

/// One reason an entry keeps the vault it is in from being exported: this
/// version's own import would skip the entry (`FORMAT.md` §6, rules 6 and
/// 7), and a backup that comes back an account short is not written. See
/// [`VaultContents::check_exportable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportBlock {
    /// This text field is longer than an entry may have ([`TextField`]).
    /// An issuer, an account name or a note can be shortened by an edit; a
    /// secret cannot be edited, so that account has to be removed.
    TextTooLong(TextField),
    /// The entry carries more unknown fields than an import accepts
    /// ([`MAX_IMPORT_ENTRY_UNKNOWN_BYTES`]) — which only a later version of
    /// the app can have written.
    UnknownFieldsTooLarge,
}

/// How [`Entry::secret`] is written and read: as the JSON string it has
/// always been (`FORMAT.md` §3). The wrapper is about memory, not about the
/// file.
mod secret_text {
    use super::SecretString;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(secret: &SecretString, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(secret.expose())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SecretString, D::Error> {
        String::deserialize(deserializer).map(SecretString::new)
    }
}

/// Calls `visit` on every string in a JSON tree — every string value and
/// every object key, at every depth — and leaves `null` where the tree was.
/// (Object keys cannot be changed in place, so the tree is taken apart to
/// reach them.)
fn for_each_string_in(value: &mut JsonValue, visit: &mut dyn FnMut(&mut String)) {
    match std::mem::take(value) {
        JsonValue::String(mut text) => visit(&mut text),
        JsonValue::Array(items) => {
            for mut item in items {
                for_each_string_in(&mut item, visit);
            }
        }
        JsonValue::Object(fields) => {
            for (mut key, mut item) in fields {
                visit(&mut key);
                for_each_string_in(&mut item, visit);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
    }
}

/// Overwrites every string in a JSON tree — values and object keys, at
/// every depth — and leaves `null` in its place.
///
/// For JSON that was parsed from something that holds seeds and is not
/// kept: a payload element that turned out to be a tombstone, another
/// app's export once its accounts have been read out of it. Whether a
/// given string is a seed is not asked; all of them go.
pub fn wipe_json(value: &mut JsonValue) {
    for_each_string_in(value, &mut wipe_text);
}

/// Overwrites one string. Everything in this crate that wipes parsed JSON
/// comes down to this.
fn wipe_text(text: &mut String) {
    #[cfg(test)]
    tests::note_text_wiped(text);
    text.zeroize();
}

/// A JSON tree that holds seeds: [`wipe_json`] is run on it when it is
/// dropped, however the code holding it is left.
pub struct SecretJson(JsonValue);

impl SecretJson {
    /// Takes `value` into this wrapper's care.
    pub fn new(value: JsonValue) -> Self {
        SecretJson(value)
    }

    /// The tree, to read.
    pub fn expose(&self) -> &JsonValue {
        &self.0
    }
}

impl Drop for SecretJson {
    fn drop(&mut self) {
        wipe_json(&mut self.0);
    }
}

/// Read exactly as the JSON value it wraps.
impl<'de> Deserialize<'de> for SecretJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        JsonValue::deserialize(deserializer).map(SecretJson)
    }
}

impl fmt::Debug for SecretJson {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretJson(..)")
    }
}

/// The **size of an entry's unknown fields** — what
/// [`MAX_IMPORT_ENTRY_UNKNOWN_BYTES`] bounds (`FORMAT.md` §6 rule 7).
///
/// It is the length in bytes of the unknown members written as one JSON
/// object with no whitespace, **with every number counted as
/// [`UNKNOWN_FIELD_NUMBER_SIZE`] (24) bytes whatever its value**:
///
/// - an object is `{`, its members separated by `,`, and `}`; a member is
///   its name (a string), `:`, and its value. An array is `[`, its elements
///   separated by `,`, and `]`;
/// - a string is two quotation marks around its characters, where `"` and
///   `\` count 2 each; U+0008, U+0009, U+000A, U+000C and U+000D count 2
///   each (`\b` `\t` `\n` `\f` `\r`); any other character below U+0020
///   counts 6 (`\u00XX`); and every other character counts the bytes of
///   its UTF-8 encoding;
/// - `true` and `null` count 4, `false` 5;
/// - a number counts 24.
///
/// No unknown fields at all is `{}`: 2.
///
/// A number is given a fixed size because how long a number is written
/// differs between JSON writers (`100`, `100.0`, `1e2`), and this measure
/// has to come out the same in any implementation; 24 is the longest this
/// one writes, so the size is never less than what the fields really add
/// to a file. The order of members does not change the size. Everything
/// else is how any minimal JSON writer writes it.
pub fn unknown_fields_size(fields: &BTreeMap<String, JsonValue>) -> usize {
    fn string(text: &str) -> usize {
        let characters: usize = text
            .chars()
            .map(|c| match c {
                '"' | '\\' | '\u{8}' | '\t' | '\n' | '\u{c}' | '\r' => 2,
                c if u32::from(c) < 0x20 => 6,
                c => c.len_utf8(),
            })
            .sum();
        characters.saturating_add(2)
    }

    fn separators(count: usize) -> usize {
        count.saturating_sub(1)
    }

    fn value_size(value: &JsonValue) -> usize {
        match value {
            JsonValue::Null | JsonValue::Bool(true) => 4,
            JsonValue::Bool(false) => 5,
            JsonValue::Number(_) => UNKNOWN_FIELD_NUMBER_SIZE,
            JsonValue::String(text) => string(text),
            JsonValue::Array(items) => items
                .iter()
                .fold(2usize.saturating_add(separators(items.len())), |size, item| size.saturating_add(value_size(item))),
            JsonValue::Object(members) => members.iter().fold(
                2usize.saturating_add(separators(members.len())),
                |size, (name, member)| {
                    size.saturating_add(string(name)).saturating_add(1).saturating_add(value_size(member))
                },
            ),
        }
    }

    fields.iter().fold(2usize.saturating_add(separators(fields.len())), |size, (name, member)| {
        size.saturating_add(string(name)).saturating_add(1).saturating_add(value_size(member))
    })
}

/// What is left of a deleted entry: its `id` and when it was deleted
/// (`FORMAT.md` §3a; decided 2026-12-11). Kept so that a later sync can
/// tell "deleted here" from "never seen here".
///
/// Nothing else, by construction — there is no field here a secret, an
/// issuer, an account, a note or a parameter could be kept in, and no map
/// of unknown fields either: an element of `entries` that carries a
/// `deleted_at` is read as these two values and everything else on it is
/// discarded. That is how a file from before this rule (where a deleted
/// entry was the whole entry with `deleted_at` set) loses its deleted
/// accounts' secrets the first time it is saved again.
///
/// In a file, a tombstone is the object `{"id": …, "deleted_at": …}` among
/// the payload's `entries`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    pub id: Uuid,
    /// Unix seconds.
    pub deleted_at: i64,
}

/// `entry` exactly as the seal path writes it: a copy with every `ext` key
/// that collides with a name an `entries` element gives a meaning to
/// ([`RESERVED_ENTRY_FIELDS`]) removed. Every other `ext` key is kept, so
/// the I9 round trip of genuinely unknown fields is unaffected — a payload
/// [`open_vault`] produced never has a reserved key in `ext` to begin with
/// (serde routes those to the real fields), so this only ever changes an
/// entry some caller built by hand.
fn without_reserved_ext_keys(entry: &Entry) -> Entry {
    let mut entry = entry.clone();
    entry
        .ext
        .retain(|key, _| !RESERVED_ENTRY_FIELDS.contains(&key.as_str()));
    entry
}

/// Whether `read_back` — entries read out of a file just sealed — are
/// exactly the entries `meant` to be in it: as many, in the same order, and
/// each one equal in every field and in every unknown field.
///
/// "As sealed": the seal never writes an unknown field named like one of an
/// entry's own ([`RESERVED_ENTRY_FIELDS`]), so such a key in `meant` is
/// expected to be absent from `read_back`, not present. (No entry this
/// crate read from a file has one.)
///
/// This is the comparison behind both read-backs — the on-device save's
/// (`ffi`) and an export's ([`ExportKey::seal`]). Until 2026-12-11 the
/// save's compared only how many entries there were.
pub fn entries_read_back_as_meant(read_back: &[Entry], meant: &[Entry]) -> bool {
    read_back.len() == meant.len() && read_back.iter().zip(meant).all(|(read_back, meant)| {
        // Every field, by name: a field added to `Entry` later does not
        // compile here until it is compared too.
        let Entry {
            id,
            entry_type,
            issuer,
            account,
            secret,
            algorithm,
            digits,
            period,
            counter,
            note,
            favorite,
            sort,
            created_at,
            updated_at,
            ext,
        } = meant;

        read_back.id == *id
            && read_back.entry_type == *entry_type
            && read_back.issuer == *issuer
            && read_back.account == *account
            && read_back.secret == *secret
            && read_back.algorithm == *algorithm
            && read_back.digits == *digits
            && read_back.period == *period
            && read_back.counter == *counter
            && read_back.note == *note
            && read_back.favorite == *favorite
            && read_back.sort == *sort
            && read_back.created_at == *created_at
            && read_back.updated_at == *updated_at
            && read_back
                .ext
                .iter()
                .eq(ext.iter().filter(|(key, _)| !RESERVED_ENTRY_FIELDS.contains(&key.as_str())))
    })
}

/// One element of the payload's `entries` array as it is read: a live
/// [`Entry`], or a [`Tombstone`]. What tells them apart is `deleted_at` —
/// present and not `null` means the entry is deleted.
enum EntryRecord {
    Live(Box<Entry>),
    Tombstone(Tombstone),
}

impl<'de> Deserialize<'de> for EntryRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RecordVisitor;

        impl<'de> Visitor<'de> for RecordVisitor {
            type Value = EntryRecord;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an entry object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<EntryRecord, A::Error> {
                // Every key, in order, repeats included: a key that appears
                // twice must stay visible to the checks below (and to
                // `Entry`'s own), not be silently resolved by a map.
                //
                // Held in `RawFields`, which overwrites every string in it
                // when this function is left, by any way out. One of these
                // values is a secret: a live entry's, which is copied into
                // the `Entry` below, or — in a file from before 2026-12-11
                // — a deleted entry's, which is read by nothing and must
                // not outlive this function.
                let mut pairs = RawFields(Vec::new());
                while let Some(pair) = map.next_entry::<String, JsonValue>()? {
                    pairs.0.push(pair);
                }
                let pairs = &pairs.0;

                let mut markers = pairs.iter().filter(|(key, _)| key == "deleted_at").map(|(_, value)| value);
                let marker = markers.next().cloned();
                if markers.next().is_some() {
                    return Err(de::Error::duplicate_field("deleted_at"));
                }

                match marker {
                    // Deleted. Only `id` and `deleted_at` are read; whatever
                    // else the object carries — a whole entry, in a file
                    // from before 2026-12-11 — is not looked at and not
                    // kept.
                    Some(value) if !value.is_null() => {
                        let deleted_at = value
                            .as_i64()
                            .ok_or_else(|| de::Error::custom("`deleted_at` is not a whole number of seconds"))?;

                        let mut ids = pairs.iter().filter(|(key, _)| key == "id").map(|(_, value)| value);
                        let id = ids.next().ok_or_else(|| de::Error::missing_field("id"))?;
                        if ids.next().is_some() {
                            return Err(de::Error::duplicate_field("id"));
                        }
                        let id = id
                            .as_str()
                            .and_then(|text| Uuid::parse_str(text).ok())
                            .ok_or_else(|| de::Error::custom("a tombstone's `id` is not a UUID"))?;

                        Ok(EntryRecord::Tombstone(Tombstone { id, deleted_at }))
                    }
                    // Live. A `"deleted_at": null` says the same as no
                    // `deleted_at` at all and is dropped rather than kept
                    // as an unknown field.
                    //
                    // The entry is read *from* the fields, not made *of*
                    // them: they stay where they are, to be wiped, and the
                    // entry gets its own copy of each value — its secret
                    // straight into a `SecretString`. (Moving the values
                    // into the entry would save that copy, and would leave
                    // whatever an entry that fails to parse had not yet
                    // consumed to be freed as it is.)
                    _ => {
                        let live = pairs
                            .iter()
                            .filter(|(key, _)| key != "deleted_at")
                            .map(|(key, value)| (key.as_str(), value));
                        let entry = Entry::deserialize(de::value::MapDeserializer::<_, serde_json::Error>::new(live))
                            .map_err(de::Error::custom)?;
                        Ok(EntryRecord::Live(Box::new(entry)))
                    }
                }
            }
        }

        deserializer.deserialize_map(RecordVisitor)
    }
}

/// The fields of one `entries` element as they were read from the
/// decrypted payload. Every string in them — names and values — is
/// overwritten when this is dropped.
struct RawFields(Vec<(String, JsonValue)>);

impl Drop for RawFields {
    fn drop(&mut self) {
        for (key, value) in &mut self.0 {
            wipe_text(key);
            wipe_json(value);
        }
    }
}

/// One element of the payload's `entries` array as it is written.
#[derive(Serialize)]
#[serde(untagged)]
enum RecordOut<'a> {
    Live(Box<Entry>),
    Tombstone(&'a Tombstone),
}

// ---------------------------------------------------------------------
// File layout
// ---------------------------------------------------------------------

/// A key slot. `slot_type` is `"passphrase"` for every slot this build
/// writes (the only slot type that exists yet — `recovery` and per-device
/// slots are phase 3). `fields` holds every other key in the slot object
/// (`kdf`, `m_kib`, `t`, `p`, `salt`, `wrapped_key`, or anything a future
/// slot type adds) as raw JSON, via `#[serde(flatten)]` — this lets a slot
/// of a type this build doesn't understand round-trip unchanged (I9)
/// instead of being rejected or silently dropped, since a later phase can
/// add a new slot type without bumping the file's top-level `version`
/// (`FORMAT.md`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Slot {
    #[serde(rename = "type")]
    pub slot_type: String,
    #[serde(flatten)]
    pub fields: BTreeMap<String, JsonValue>,
}

impl Slot {
    /// Builds the one slot type this version writes: a `passphrase` slot
    /// wrapping the file's payload key (for an export, the key generated
    /// for that export — see [`seal_vault_for_export`]), from
    /// [`crypto::PassphraseSlot`]'s raw bytes.
    fn from_passphrase(wrap: &crypto::PassphraseSlot) -> Self {
        let mut fields = BTreeMap::new();
        fields.insert("kdf".to_string(), JsonValue::String("argon2id".to_string()));
        fields.insert("m_kib".to_string(), JsonValue::from(wrap.params.m_kib));
        fields.insert("t".to_string(), JsonValue::from(wrap.params.t_cost));
        fields.insert("p".to_string(), JsonValue::from(wrap.params.p_cost));
        fields.insert(
            "salt".to_string(),
            JsonValue::String(BASE64.encode(wrap.salt)),
        );
        fields.insert(
            "wrapped_key".to_string(),
            JsonValue::String(BASE64.encode(&wrap.wrapped_key)),
        );
        Slot {
            slot_type: "passphrase".to_string(),
            fields,
        }
    }

    /// Recovers a [`crypto::PassphraseSlot`] from this slot's fields, or
    /// `None` if this isn't a (well-formed) `passphrase` slot — callers
    /// use this to find the slot to try, not to report a specific error
    /// for a malformed one (a malformed slot and "no such slot" are
    /// handled the same way: keep looking, then report
    /// [`VaultError::NoPassphraseSlot`] if nothing usable was found).
    ///
    /// Public so that code outside this crate (in practice `ffi`'s tests,
    /// which check that two exports share no key) can decode a slot it
    /// read from a [`VaultFile`] without re-implementing this — it exposes
    /// nothing the slot's own public `fields` don't already hold.
    pub fn as_passphrase(&self) -> Option<crypto::PassphraseSlot> {
        if self.slot_type != "passphrase" {
            return None;
        }
        let kdf = self.fields.get("kdf")?.as_str()?;
        if kdf != "argon2id" {
            return None;
        }
        let m_kib = self.fields.get("m_kib")?.as_u64()?.try_into().ok()?;
        let t_cost = self.fields.get("t")?.as_u64()?.try_into().ok()?;
        let p_cost = self.fields.get("p")?.as_u64()?.try_into().ok()?;
        let salt_text = self.fields.get("salt")?.as_str()?;
        let wrapped_key_text = self.fields.get("wrapped_key")?.as_str()?;

        let salt_bytes = BASE64.decode(salt_text).ok()?;
        let salt: [u8; crypto::SALT_LEN] = salt_bytes.try_into().ok()?;
        let wrapped_key = BASE64.decode(wrapped_key_text).ok()?;

        Some(crypto::PassphraseSlot {
            params: crypto::Argon2Params { m_kib, t_cost, p_cost },
            salt,
            wrapped_key,
        })
    }
}

/// The header fields that are authenticated together with the payload as
/// AEAD associated data (`FORMAT.md`: "slots and parameters cannot be
/// swapped unnoticed"). Deliberately excludes `nonce` and `payload`
/// themselves — those aren't "header metadata", and `nonce` tampering is
/// already caught for free (decrypting with a different nonce than the one
/// used to seal fails to authenticate on its own).
///
/// It also excludes every top-level field this version does not recognize
/// ([`Carried::file_fields`]): the authenticated header is exactly these
/// five fields and is frozen (`FORMAT.md` §5a), so a field added beside
/// them is carried but **not authenticated**.
///
/// Field order here is fixed (struct declaration order, which
/// `serde_json` preserves) so the same bytes are reproduced on seal and on
/// open — this is an internal implementation detail, not part of the
/// on-disk format itself (the AAD bytes are never written to the file).
#[derive(Serialize)]
struct HeaderAad<'a> {
    format: &'a str,
    version: u32,
    vault_id: Uuid,
    slots: &'a [Slot],
    cipher: &'a str,
}

fn header_aad(format: &str, version: u32, vault_id: Uuid, slots: &[Slot], cipher: &str) -> Vec<u8> {
    let header = HeaderAad { format, version, vault_id, slots, cipher };
    // `serde_json::to_vec` on a plain struct (no maps) cannot fail.
    serde_json::to_vec(&header).expect("header AAD serialization cannot fail")
}

/// The on-disk (or on-the-wire, for an export) vault file shape, exactly
/// as described in `FORMAT.md`. `ext` preserves any top-level field this
/// build doesn't recognize (I9).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub format: String,
    pub version: u32,
    pub vault_id: Uuid,
    #[serde(default)]
    pub slots: Vec<Slot>,
    pub cipher: String,
    /// Base64 (standard alphabet, with padding) of the 24-byte nonce.
    pub nonce: String,
    /// Base64 (standard alphabet, with padding) of the ciphertext
    /// (encrypted payload document plus its 16-byte Poly1305 tag).
    pub payload: String,
    #[serde(flatten)]
    pub ext: BTreeMap<String, JsonValue>,
}

/// The parts of a vault file this version reads but does not interpret,
/// and writes back exactly as it found them when the same vault is saved
/// again (`FORMAT.md` §7, invariant I9). Empty for a vault this version
/// created.
///
/// "Exactly" means as JSON values: a string, a boolean, `null`, an array
/// or an object comes back the same, and so does a number that is a whole
/// number between −2⁶³ and 2⁶⁴−1 or a double. Not preserved are the order of
/// an object's keys, insignificant whitespace, the spelling of a number
/// (`1e2` comes back as `100.0`), and the digits of a number that is
/// neither of those two kinds, which is rounded to the nearest double when
/// it is first read.
///
/// A name this version writes itself is never written from here, at any
/// level ([`RESERVED_FILE_FIELDS`], [`RESERVED_PAYLOAD_FIELDS`],
/// [`RESERVED_SLOT_FIELDS`]); a file this crate read never puts one here.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Carried {
    /// Top-level keys of the file other than the seven of `FORMAT.md` §2.
    /// **Not authenticated**: they sit outside both the encrypted payload
    /// and the authenticated header (§5a), so anyone who can write the file
    /// can add, change or remove them without the file failing to open.
    pub file_fields: BTreeMap<String, JsonValue>,
    /// The file's slots, every field of each. Authenticated (they are part
    /// of the header, §5a). For the on-device file, which this version
    /// writes no slot of its own into, these can only be slots a later
    /// version added: they are carried, never used.
    pub slots: Vec<Slot>,
    /// Keys of the decrypted payload document other than `schema` and
    /// `entries` (`FORMAT.md` §3). Encrypted and authenticated with the
    /// rest of the payload.
    pub payload_fields: BTreeMap<String, JsonValue>,
}

/// Everything one vault file holds once it is open. See this module's
/// documentation for the three parts.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultContents {
    /// Identifies the vault across re-seals (`FORMAT.md` §2). Callers
    /// generate one once (`Uuid::new_v4()`) when a vault is first created
    /// and keep it for every later seal of that vault.
    pub vault_id: Uuid,
    /// The live entries, in the order the file listed them.
    pub entries: Vec<Entry>,
    /// The deleted entries' markers.
    pub tombstones: Vec<Tombstone>,
    /// What this version does not interpret and writes back unchanged.
    pub carried: Carried,
}

impl VaultContents {
    /// A new, empty vault.
    pub fn new(vault_id: Uuid) -> Self {
        Self::with_entries(vault_id, Vec::new())
    }

    /// A vault holding `entries` and nothing else: no tombstones, nothing
    /// carried.
    pub fn with_entries(vault_id: Uuid, entries: Vec<Entry>) -> Self {
        Self { vault_id, entries, tombstones: Vec::new(), carried: Carried::default() }
    }

    /// Whether this vault can be exported at all. It cannot if this
    /// version's own import would refuse the file, or any account in it —
    /// an export that would come back incomplete is not written:
    ///
    /// - more than [`MAX_IMPORT_ENTRIES`] live entries
    ///   ([`EXPORT_TOO_MANY_ENTRIES`]);
    /// - an entry whose unknown fields are over
    ///   [`MAX_IMPORT_ENTRY_UNKNOWN_BYTES`]
    ///   ([`EXPORT_ENTRY_UNKNOWN_FIELDS_TOO_LARGE`]). An import would skip
    ///   that account, and a backup that silently lacks an account is worse
    ///   than no backup. Nothing this version does can put that much on an
    ///   entry — an import refuses it — so this is a vault last saved by a
    ///   later version, which is the one to export it;
    /// - an entry with an issuer, a name or a note over its limit
    ///   ([`TextField`]; [`EXPORT_ENTRY_TEXT_TOO_LONG`]) — for the same
    ///   reason: an import would skip it. Only a vault from before the
    ///   limits, or from a later version, can hold one, and the entry can
    ///   be found (it is in the list) and shortened.
    ///
    /// Which entries those are, the last two kinds, is what
    /// [`VaultContents::entries_blocking_export`] answers — from the same
    /// test of each entry ([`Entry::export_blocks`]), so the two cannot
    /// disagree.
    ///
    /// Derives nothing and allocates nothing, so that it can be asked
    /// before a key is derived.
    pub fn check_exportable(&self) -> Result<(), VaultError> {
        if self.entries.len() > MAX_IMPORT_ENTRIES {
            return Err(VaultError::Malformed(EXPORT_TOO_MANY_ENTRIES.to_string()));
        }
        let blocked_by = |wanted: fn(&ExportBlock) -> bool| {
            self.entries.iter().any(|entry| entry.export_blocks().any(|block| wanted(&block)))
        };
        if blocked_by(|block| matches!(block, ExportBlock::UnknownFieldsTooLarge)) {
            return Err(VaultError::Malformed(EXPORT_ENTRY_UNKNOWN_FIELDS_TOO_LARGE.to_string()));
        }
        if blocked_by(|block| matches!(block, ExportBlock::TextTooLong(_))) {
            return Err(VaultError::Malformed(EXPORT_ENTRY_TEXT_TOO_LONG.to_string()));
        }
        Ok(())
    }

    /// The live entries that keep this vault from being exported, each
    /// with every reason it does ([`Entry::export_blocks`]), in the vault's
    /// order. Empty for a vault no entry of which blocks an export — which
    /// is every vault this version alone has written to.
    ///
    /// This is what lets an app say *which* account has to be shortened or
    /// removed before a backup can be made: [`check_exportable`]'s refusal
    /// is one fixed text for the whole vault. An entry is named here
    /// exactly when that check fails on its account (and not for the two
    /// reasons that are no one entry's: more accounts than a backup may
    /// hold, or a file that would be too large).
    ///
    /// [`check_exportable`]: VaultContents::check_exportable
    pub fn entries_blocking_export(&self) -> Vec<(Uuid, Vec<ExportBlock>)> {
        self.entries
            .iter()
            .filter_map(|entry| {
                let blocks: Vec<ExportBlock> = entry.export_blocks().collect();
                (!blocks.is_empty()).then_some((entry.id, blocks))
            })
            .collect()
    }

    /// Overwrites every entry's secret **where it is**, now, without
    /// waiting for the entries to be dropped. The entries are left in
    /// place with empty secrets; this is for the moment a vault is locked,
    /// just before it is discarded.
    ///
    /// (A secret is also overwritten when its entry is dropped. This does
    /// it while the entry is still there to be looked at, so that a lock
    /// does not depend on what the compiler makes of the drop.)
    pub fn wipe_secrets(&mut self) {
        for entry in &mut self.entries {
            entry.secret.zeroize();
        }
    }

    /// Makes every id in the vault mean one thing (`FORMAT.md` §3b). A
    /// file this version wrote never needs it; one that holds the same id
    /// more than once — on live entries, on tombstones, or on both — is a
    /// contradiction that every later operation by id would otherwise carry
    /// on.
    ///
    /// Settled so that nothing that could show a code is lost, and no
    /// other entry's deletion is forgotten:
    ///
    /// - **two live entries under one id that show the same codes**
    ///   ([`Entry::shows_the_same_codes_as`]) are one account, saved twice.
    ///   The copy with the later `updated_at` is kept (the earlier in the
    ///   file, if they are equal), where the earlier one was. Each entry
    ///   is compared with *every* entry that came under that id before it,
    ///   not only the first;
    /// - **a live entry under an id that is in use, showing other codes
    ///   than every entry before it under that id**, is another account.
    ///   It stays, under another id: the first of `id ⊕ 1`, `id ⊕ 2`, …
    ///   that is not the id of *any* element of the payload — live or
    ///   deleted, before it or after it — and has not been given to
    ///   another entry here. So it can never be taken for an entry that
    ///   really has that id, and never meets that entry's tombstone;
    /// - **an id both live and deleted** is live, and the tombstone goes;
    /// - **an id deleted twice** is one tombstone, with the later
    ///   `deleted_at`, where the first one was.
    fn settle_ids(&mut self) {
        // Every id the payload uses, on a live entry or a tombstone,
        // anywhere in it: an entry that has to be given another id is never
        // given one of these, nor one already given out here.
        let mut taken: HashSet<Uuid> =
            self.entries.iter().map(|e| e.id).chain(self.tombstones.iter().map(|t| t.id)).collect();
        // For each id as the file gave it: where the entries that came
        // under it now are (the first of them still has that id).
        let mut came_under: HashMap<Uuid, Vec<usize>> = HashMap::with_capacity(self.entries.len());
        let mut settled: Vec<Entry> = Vec::with_capacity(self.entries.len());
        for mut entry in std::mem::take(&mut self.entries) {
            let others = came_under.entry(entry.id).or_default();
            if let Some(&same) = others.iter().find(|&&at| settled[at].shows_the_same_codes_as(&entry)) {
                // The same account, saved again: the later copy, where —
                // and under the id — the earlier one was.
                if entry.updated_at > settled[same].updated_at {
                    entry.id = settled[same].id;
                    settled[same] = entry;
                }
                continue;
            }
            if !others.is_empty() {
                // Another account under an id that is in use: it stays, as
                // itself, under an id nothing in this file has.
                let given = entry.id.as_u128();
                let free = (1u32..).map(|k| Uuid::from_u128(given ^ u128::from(k))).find(|id| !taken.contains(id));
                // Four thousand million candidates and at most as many
                // entries as fit in memory: there is always a free one.
                if let Some(id) = free {
                    entry.id = id;
                    taken.insert(id);
                }
            }
            others.push(settled.len());
            settled.push(entry);
        }
        self.entries = settled;

        let mut tombstone_of: HashMap<Uuid, usize> = HashMap::with_capacity(self.tombstones.len());
        let mut kept: Vec<Tombstone> = Vec::with_capacity(self.tombstones.len());
        for tombstone in std::mem::take(&mut self.tombstones) {
            // An id that came on a live entry is live: the first entry
            // that came under it still has it. (An id *given* to an entry
            // above is never a tombstone's — see `taken`.)
            if came_under.contains_key(&tombstone.id) {
                continue;
            }
            match tombstone_of.get(&tombstone.id).copied() {
                None => {
                    tombstone_of.insert(tombstone.id, kept.len());
                    kept.push(tombstone);
                }
                Some(first) => kept[first].deleted_at = kept[first].deleted_at.max(tombstone.deleted_at),
            }
        }
        self.tombstones = kept;
    }

    /// Drops every tombstone that was made more than
    /// [`TOMBSTONE_RETENTION_SECS`] (90 days) before `now`, and returns how
    /// many were dropped (`FORMAT.md` §3a: a tombstone is kept for 90
    /// days).
    ///
    /// A tombstone exists only so that a later sync can learn the entry was
    /// deleted; after the retention window it is nothing but a record of
    /// when the user deleted something. This crate has no clock, so the
    /// caller says what time it is — in practice `ffi`, each time a vault
    /// is opened; the tombstones it drops are gone from the file at the
    /// next save. A tombstone dated in the future (the clock was ahead when
    /// it was made) is kept until `now` catches up.
    pub fn purge_expired_tombstones(&mut self, now: i64) -> usize {
        let oldest_kept = now.saturating_sub(TOMBSTONE_RETENTION_SECS);
        let before = self.tombstones.len();
        self.tombstones.retain(|tombstone| tombstone.deleted_at >= oldest_kept);
        before - self.tombstones.len()
    }
}

/// Only the `schema` of a payload document, read on its own before
/// anything else of it is: everything beside it is skipped without being
/// built. What a payload says its schema is decides whether this version
/// reads the rest at all (`FORMAT.md` §3; owner's decision, 2026-12-11).
struct SchemaProbe {
    /// Whatever the payload has under `schema` — any JSON value — or
    /// nothing, when it has no such member.
    schema: Option<JsonValue>,
}

impl<'de> Deserialize<'de> for SchemaProbe {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ProbeVisitor;

        impl<'de> Visitor<'de> for ProbeVisitor {
            type Value = SchemaProbe;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a payload object")
            }

            // Only an object is a payload. Its `schema` member is kept; the
            // value of every other member is passed over without being
            // built. A payload that names `schema` twice is not one this
            // function will choose between.
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<SchemaProbe, A::Error> {
                let mut schema = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "schema" {
                        if schema.is_some() {
                            return Err(de::Error::duplicate_field("schema"));
                        }
                        schema = Some(map.next_value::<JsonValue>()?);
                    } else {
                        map.next_value::<de::IgnoredAny>()?;
                    }
                }
                Ok(SchemaProbe { schema })
            }
        }

        deserializer.deserialize_map(ProbeVisitor)
    }
}

impl SchemaProbe {
    /// `Ok` for a payload this version reads: one whose `schema` is the
    /// whole number [`PAYLOAD_SCHEMA`], written as a JSON integer. Anything
    /// else — another number, `1.0`, a string, nothing at all — is a
    /// payload this version must not guess at.
    fn check(&self) -> Result<(), VaultError> {
        match self.schema.as_ref().map(JsonValue::as_u64) {
            Some(Some(schema)) if schema == u64::from(PAYLOAD_SCHEMA) => Ok(()),
            Some(Some(other)) => {
                // At most the cap, so it fits.
                Err(VaultError::UnsupportedSchema(other.min(u64::from(REPORTED_NUMBER_CAP)) as u32))
            }
            Some(None) | None => Err(VaultError::UnsupportedSchema(0)),
        }
    }
}

/// The payload document as it is read: `{"schema": 1, "entries": [...]}`
/// plus whatever else a later version put beside those two keys.
///
/// By the time this is read `schema` is known to be [`PAYLOAD_SCHEMA`]
/// ([`SchemaProbe`]), which is also what is always written.
#[derive(Deserialize)]
struct PayloadIn {
    #[serde(rename = "schema")]
    _schema: u32,
    entries: Vec<EntryRecord>,
    #[serde(flatten)]
    ext: BTreeMap<String, JsonValue>,
}

/// The payload document as it is written.
#[derive(Serialize)]
struct PayloadOut<'a> {
    schema: u32,
    entries: Vec<RecordOut<'a>>,
    #[serde(flatten)]
    ext: BTreeMap<&'a str, &'a JsonValue>,
}

/// `fields` without the names in `reserved`, borrowed for writing.
fn without_reserved<'a>(
    fields: &'a BTreeMap<String, JsonValue>,
    reserved: &[&str],
) -> BTreeMap<&'a str, &'a JsonValue> {
    fields
        .iter()
        .filter(|(key, _)| !reserved.contains(&key.as_str()))
        .map(|(key, value)| (key.as_str(), value))
        .collect()
}

/// Validates the fields every reader checks regardless of which key
/// (platform key store vault key, or a passphrase-unwrapped one) will be
/// used to open the payload: the format tag, the version, and the cipher.
fn validate_header(file: &VaultFile) -> Result<(), VaultError> {
    if file.format != FORMAT_NAME {
        return Err(VaultError::UnsupportedFormat);
    }
    if file.version != CURRENT_VERSION {
        return Err(VaultError::UnsupportedVersion(file.version.min(REPORTED_NUMBER_CAP)));
    }
    if file.cipher != CIPHER_NAME {
        return Err(VaultError::UnsupportedCipher);
    }
    Ok(())
}

/// Parses `bytes` as a vault file and checks its header.
fn read_file(bytes: &[u8]) -> Result<VaultFile, VaultError> {
    // Not the parser's message: see `json_fault`.
    let file: VaultFile =
        serde_json::from_slice(bytes).map_err(|e| VaultError::Malformed(format!("not a vault file: {}", json_fault(&e))))?;
    validate_header(&file)?;
    Ok(file)
}

/// Decrypts `file`'s payload under `vault_key`, having already validated
/// the header, and returns everything the file holds. Shared by
/// [`open_vault`] and [`open_vault_with_passphrase`] once each has obtained
/// the key by its own means.
fn decrypt_contents(file: VaultFile, vault_key: &crypto::VaultKey) -> Result<VaultContents, VaultError> {
    let nonce_bytes = BASE64
        .decode(&file.nonce)
        .map_err(|_| VaultError::Malformed("nonce is not valid base64".to_string()))?;
    let nonce: [u8; crypto::NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| VaultError::Malformed("nonce has the wrong length".to_string()))?;
    let ciphertext = BASE64
        .decode(&file.payload)
        .map_err(|_| VaultError::Malformed("payload is not valid base64".to_string()))?;

    let aad = header_aad(&file.format, file.version, file.vault_id, &file.slots, &file.cipher);
    let plaintext = crypto::open(vault_key.as_bytes(), &nonce, &aad, &ciphertext)
        .map_err(|_| VaultError::Tampered)?;

    // `plaintext` is every seed in the vault, as JSON. It is a
    // `SecretBytes`: overwritten when this function returns, whether the
    // payload parsed or not.
    //
    // The parser's own error is deliberately not forwarded: it can quote a
    // field's value, and these values are the user's secrets.
    //
    // The schema first, by itself. A payload laid out to another schema is
    // refused as that — "written by a later version" — whatever the rest of
    // it looks like to this one, and before any of the rest is read as if
    // it were schema 1. (One extra pass over the JSON, which builds
    // nothing.)
    serde_json::from_slice::<SchemaProbe>(plaintext.expose())
        .map_err(|_| VaultError::Malformed(PAYLOAD_MALFORMED.to_string()))?
        .check()?;
    let payload: PayloadIn = serde_json::from_slice(plaintext.expose())
        .map_err(|_| VaultError::Malformed(PAYLOAD_MALFORMED.to_string()))?;

    let mut entries = Vec::new();
    let mut tombstones = Vec::new();
    for record in payload.entries {
        match record {
            EntryRecord::Live(entry) => entries.push(*entry),
            EntryRecord::Tombstone(tombstone) => tombstones.push(tombstone),
        }
    }

    Ok(VaultContents {
        vault_id: file.vault_id,
        entries,
        tombstones,
        carried: Carried { file_fields: file.ext, slots: file.slots, payload_fields: payload.ext },
    })
}

/// `value` as JSON, in a buffer that is wiped when it is dropped and that
/// was never anywhere else: the value is serialized twice, the first time
/// only to learn the length, the second into a buffer reserved at exactly
/// that length. (`serde_json::to_vec` grows its buffer as it goes; each
/// time it does, the allocator frees the outgrown one with part of the
/// payload still in it.)
pub fn serialize_secret<T: Serialize>(value: &T) -> Result<SecretBytes, serde_json::Error> {
    /// Keeps nothing of what is written to it but how much there was.
    struct LengthOnly(usize);

    impl std::io::Write for LengthOnly {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut length = LengthOnly(0);
    serde_json::to_writer(&mut length, value)?;

    let mut bytes = SecretBytes::new(Vec::with_capacity(length.0));
    serde_json::to_writer(&mut *bytes.expose_mut(), value)?;
    Ok(bytes)
}

/// Everything [`seal_file`] writes besides the key it writes it under.
struct FileParts<'a> {
    vault_id: Uuid,
    entries: &'a [Entry],
    tombstones: &'a [Tombstone],
    payload_fields: &'a BTreeMap<String, JsonValue>,
    slots: Vec<Slot>,
    file_fields: &'a BTreeMap<String, JsonValue>,
}

/// The one place a vault file is written. Every name this version writes
/// itself is kept out of what is carried, at every level, so that nothing
/// this crate seals can fail to open again:
///
/// - an entry's `ext` loses [`RESERVED_ENTRY_FIELDS`];
/// - the payload's carried fields lose [`RESERVED_PAYLOAD_FIELDS`];
/// - each slot's fields lose [`RESERVED_SLOT_FIELDS`];
/// - the file's carried fields lose [`RESERVED_FILE_FIELDS`].
fn seal_file(parts: FileParts<'_>, vault_key: &crypto::VaultKey) -> Result<Vec<u8>, VaultError> {
    let mut records: Vec<RecordOut<'_>> = parts
        .entries
        .iter()
        .map(|entry| RecordOut::Live(Box::new(without_reserved_ext_keys(entry))))
        .collect();
    records.extend(parts.tombstones.iter().map(RecordOut::Tombstone));

    let payload = PayloadOut {
        schema: PAYLOAD_SCHEMA,
        entries: records,
        ext: without_reserved(parts.payload_fields, RESERVED_PAYLOAD_FIELDS),
    };
    // Every seed in the vault, as JSON, about to be encrypted: wiped when
    // this function returns. (`payload` itself holds a copy of each entry,
    // whose secrets are wiped with it.)
    let payload_bytes = serialize_secret(&payload)
        .map_err(|_| VaultError::Malformed("failed to serialize payload".to_string()))?;

    let mut slots = parts.slots;
    for slot in &mut slots {
        slot.fields.retain(|key, _| !RESERVED_SLOT_FIELDS.contains(&key.as_str()));
    }

    let nonce = crypto::random_nonce();
    let aad = header_aad(FORMAT_NAME, CURRENT_VERSION, parts.vault_id, &slots, CIPHER_NAME);
    let ciphertext = crypto::seal(vault_key.as_bytes(), &nonce, &aad, payload_bytes.expose())
        .map_err(|_| VaultError::Malformed("failed to seal payload".to_string()))?;

    let file = VaultFile {
        format: FORMAT_NAME.to_string(),
        version: CURRENT_VERSION,
        vault_id: parts.vault_id,
        slots,
        cipher: CIPHER_NAME.to_string(),
        nonce: BASE64.encode(nonce),
        payload: BASE64.encode(ciphertext),
        ext: without_reserved(parts.file_fields, RESERVED_FILE_FIELDS)
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect(),
    };

    serde_json::to_vec(&file).map_err(|_| VaultError::Malformed("failed to serialize file".to_string()))
}

/// Seals `contents` as the on-device, at-rest file, under the vault key
/// the caller obtained from the platform key store — this crate never talks
/// to a key store, so the caller (the shell, via `ffi`) is responsible for
/// keeping `vault_key` safe between calls.
///
/// Everything in `contents` is written: the live entries, the tombstones,
/// and everything carried — the unknown top-level fields, the slots exactly
/// as they were read, and the unknown payload-level fields. For a vault
/// this version created that means `slots` is empty (`FORMAT.md` §1: the
/// on-device file carries no key slots of its own).
pub fn seal_vault(contents: &VaultContents, vault_key: &crypto::VaultKey) -> Result<Vec<u8>, VaultError> {
    seal_file(
        FileParts {
            vault_id: contents.vault_id,
            entries: &contents.entries,
            tombstones: &contents.tombstones,
            payload_fields: &contents.carried.payload_fields,
            slots: contents.carried.slots.clone(),
            file_fields: &contents.carried.file_fields,
        },
        vault_key,
    )
}

/// Seals `contents` for export, under a key that exists only for this one
/// export.
///
/// A fresh random 256-bit key is generated here
/// ([`crypto::VaultKey::generate`]), the payload is encrypted under it, and
/// the file's one `passphrase` slot wraps *that* key under `passphrase`,
/// with a freshly generated salt and nonce (`FORMAT.md`: "every export a
/// fresh salt"; "every write uses a fresh nonce"). The key is wiped when
/// this function returns (`VaultKey` zeroizes on drop).
///
/// **There is deliberately no key parameter.** The on-device vault key must
/// never be written into an export, not even wrapped: if it were, that
/// hardware-protected key would be only as strong as the weakest export
/// passphrase ever used, and every export of a vault would share one
/// payload key, so cracking one would decrypt them all. A caller therefore
/// has no way to supply a key here — neither the device's nor one reused
/// from an earlier export (`FORMAT.md` §5 and §10, decision of 2026-12-11).
///
/// # What of `contents` goes into an export
///
/// An export is a new file, not a copy of the on-device one
/// (`FORMAT.md` §10, 2026-12-11):
///
/// - **the live entries**, each with its own unknown fields — written;
/// - **the unknown payload-level fields** — written: they are part of the
///   vault's contents, and a backup that left them out would silently lose
///   whatever a later version keeps there;
/// - **the tombstones** — not written. An export is a backup of accounts;
///   an import ignores tombstones in any case;
/// - **the carried slots** — not written. They wrap the *device's* key,
///   which is not the key this file is encrypted under; an export has
///   exactly its one `passphrase` slot (`FORMAT.md` §2);
/// - **the unknown top-level fields** — not written. They describe the
///   on-device file, nothing authenticates them, and this version cannot
///   know that they are fit to leave the device.
///
/// # An export this version's import would refuse is not written
///
/// A vault with more than [`MAX_IMPORT_ENTRIES`] live entries, or one that
/// seals to more than [`MAX_IMPORT_BYTES`], is refused here with
/// [`VaultError::Malformed`] ([`EXPORT_TOO_MANY_ENTRIES`] /
/// [`EXPORT_TOO_LARGE`]) — the first before any key is derived. Better an
/// error while the vault is still there to export some other way than a
/// backup that turns out to be unreadable on the day it is needed.
///
/// Uses the standard Argon2id parameters
/// ([`crypto::Argon2Params::STANDARD`]) — there is no parameter override
/// in this crate's public API, matching invariant I4.
///
/// This is [`ExportKey::derive`] followed by [`ExportKey::seal`]. A caller
/// that must not hold the vault while the key is derived — the derivation
/// takes about a second — calls those two itself.
pub fn seal_vault_for_export(contents: &VaultContents, passphrase: &str) -> Result<Vec<u8>, VaultError> {
    seal_export(contents, passphrase, crypto::Argon2Params::STANDARD)
}

/// [`seal_vault_for_export`] with the Argon2id parameters spelled out.
/// Private: the only caller outside this module's tests passes the standard
/// parameters, and the tests use cheaper ones only so that the checks
/// around the derivation can be exercised without paying for it each time.
fn seal_export(
    contents: &VaultContents,
    passphrase: &str,
    params: crypto::Argon2Params,
) -> Result<Vec<u8>, VaultError> {
    // Before any key is derived.
    contents.check_exportable()?;
    ExportKey::derive_with(passphrase, params)?.seal(contents)
}

/// The key of one export, with the `passphrase` slot that wraps it: the
/// slow half of an export — one Argon2id derivation — done, and nothing of
/// any vault touched yet.
///
/// An export is two steps so that the caller can do the slow one without
/// holding the vault, and the quick one ([`Self::seal`]) while it does:
/// nothing has to copy the vault's entries out to work on them at leisure.
///
/// The rule that an export's key is that export's alone (`FORMAT.md` §5 and
/// §10, 2026-12-11) is kept by this type's shape. The only way to make one
/// is [`Self::derive`], which generates a fresh random key — there is no
/// way to put the device's key, or any other, into one. It cannot be
/// cloned, and [`Self::seal`] consumes it: one key, one export. The key is
/// wiped when this is dropped, used or not.
pub struct ExportKey {
    key: crypto::VaultKey,
    slot: Slot,
    /// The key the passphrase derived, which wrapped `key` into `slot`.
    /// Kept for one purpose: to check, once the file is sealed, that the
    /// slot *in the file* unwraps to the key the payload is under — what a
    /// reader with the passphrase will do, without deriving it a second
    /// time. Wiped when this is dropped, like `key`.
    wrapping_key: crypto::DerivedKey,
}

impl ExportKey {
    /// Generates the key for one export and wraps it under `passphrase`
    /// with a fresh salt, at the standard Argon2id parameters. Slow: this
    /// is the key derivation.
    pub fn derive(passphrase: &str) -> Result<Self, VaultError> {
        Self::derive_with(passphrase, crypto::Argon2Params::STANDARD)
    }

    fn derive_with(passphrase: &str, params: crypto::Argon2Params) -> Result<Self, VaultError> {
        let key = crypto::VaultKey::generate();
        // (The error is `crypto`'s own text: Argon2id's fixed messages, and
        // nothing of the passphrase.)
        let (wrapped, wrapping_key) = crypto::wrap_key_keeping_the_derived_key(&key, passphrase, params)
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        Ok(Self { slot: Slot::from_passphrase(&wrapped), key, wrapping_key })
    }

    /// Seals `contents` as an export under this key, which is used up —
    /// see [`seal_vault_for_export`] for what of `contents` is written and
    /// what is refused. Quick: no key is derived here.
    ///
    /// **The file is read back before it is returned** ([`verify_export`]):
    /// opened the way a reader with the passphrase will open it, short of
    /// deriving the key again, and compared with what was meant to be in
    /// it. A backup is the only way a vault leaves a device, and is read
    /// only on the day it is needed; one that does not read back is an
    /// error here ([`EXPORT_VERIFICATION_FAILED`]), never a file.
    pub fn seal(self, contents: &VaultContents) -> Result<Vec<u8>, VaultError> {
        contents.check_exportable()?;

        let sealed = seal_file(
            FileParts {
                vault_id: contents.vault_id,
                entries: &contents.entries,
                tombstones: &[],
                payload_fields: &contents.carried.payload_fields,
                slots: vec![self.slot.clone()],
                file_fields: &BTreeMap::new(),
            },
            &self.key,
        )?;

        if sealed.len() > MAX_IMPORT_BYTES {
            return Err(VaultError::Malformed(EXPORT_TOO_LARGE.to_string()));
        }

        #[cfg(test)]
        let sealed = tests::between_sealing_and_reading_back(sealed);

        verify_export(&sealed, contents, &self.slot, &self.wrapping_key)?;
        Ok(sealed)
    }
}

/// Whether `sealed` — an export just made — reads back as the export of
/// `expected` that it is meant to be. It must:
///
/// - be a vault file this version opens, of no more than the size an import
///   accepts, with no top-level field beyond the seven of the format;
/// - have exactly one slot, and that slot exactly `slot` — the one that
///   was built, with the salt and parameters `wrapping_key` was derived
///   from;
/// - yield, when that slot's wrapped key is opened with `wrapping_key`, a
///   key the payload decrypts under. This is the reader's whole path from
///   the passphrase to the payload, except the derivation: a slot that
///   wraps some other key than the payload's fails here;
/// - hold `expected`'s vault id, exactly its live entries in their order
///   (each field, each unknown field — [`entries_read_back_as_meant`]),
///   exactly its unknown payload-level fields, and no tombstone.
///
/// The cause of a failure is not reported ([`EXPORT_VERIFICATION_FAILED`]).
fn verify_export(
    sealed: &[u8],
    expected: &VaultContents,
    slot: &Slot,
    wrapping_key: &crypto::DerivedKey,
) -> Result<(), VaultError> {
    let reads_back = || -> Option<bool> {
        if sealed.len() > MAX_IMPORT_BYTES {
            return Some(false);
        }
        let file = read_file(sealed).ok()?;
        if !file.ext.is_empty() || file.slots.as_slice() != std::slice::from_ref(slot) {
            return Some(false);
        }
        let key = crypto::unwrap_key_with_derived_key(&slot.as_passphrase()?, wrapping_key).ok()?;
        let reopened = decrypt_contents(file, &key).ok()?;
        // (The payload-level fields as the seal writes them: without any
        // named like one of the payload's own.)
        let payload_fields = without_reserved(&expected.carried.payload_fields, RESERVED_PAYLOAD_FIELDS);
        Some(
            reopened.vault_id == expected.vault_id
                && entries_read_back_as_meant(&reopened.entries, &expected.entries)
                && reopened.tombstones.is_empty()
                && reopened.carried.payload_fields.iter().map(|(key, value)| (key.as_str(), value)).eq(payload_fields),
        )
    };

    if reads_back() == Some(true) {
        Ok(())
    } else {
        Err(VaultError::Malformed(EXPORT_VERIFICATION_FAILED.to_string()))
    }
}

impl fmt::Debug for ExportKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ExportKey(..)")
    }
}

/// Opens an at-rest vault file with the vault key the caller already
/// obtained from the platform key store, and returns everything in it —
/// see [`VaultContents`].
///
/// Rejects an unknown `version` outright (I9) rather than guessing at a
/// different layout; any header tampering (a swapped slot, a swapped
/// cipher name, etc., since those are authenticated together with the
/// payload) or ciphertext tampering fails the same way as a wrong key:
/// [`VaultError::Tampered`], never a silently wrong set of entries. A slot
/// in the file is never *used* here, whatever its type — the key comes from
/// the caller — only carried.
///
/// A payload whose `schema` is not [`PAYLOAD_SCHEMA`] is refused the same
/// way ([`VaultError::UnsupportedSchema`]): nothing of it is read, and so
/// nothing of it can be written back as schema 1.
///
/// An id that appears more than once in the file — live twice, deleted
/// twice, or both live and deleted — is settled as the vault is opened, so
/// that no later operation by id carries the contradiction on
/// (`FORMAT.md` §3b). No account is lost by it.
pub fn open_vault(bytes: &[u8], vault_key: &crypto::VaultKey) -> Result<VaultContents, VaultError> {
    let file = read_file(bytes)?;
    let mut contents = decrypt_contents(file, vault_key)?;
    contents.settle_ids();
    Ok(contents)
}

/// Opens an export file using `passphrase`: finds the `passphrase` slot,
/// unwraps the file's payload key from it (the export's own key — see
/// [`seal_vault_for_export`]), and decrypts the payload. Fails closed
/// on a wrong passphrase or a tampered slot/payload — [`VaultError::WrongPassphrase`]
/// covers both "wrong passphrase" and "export file is corrupted", since
/// distinguishing them is itself information an attacker could use.
///
/// The passphrase is normalized to Unicode NFC before the key is derived
/// (`crypto::normalize_passphrase`), as it was when the file was written,
/// so it opens the file however its characters were typed.
///
/// What comes back is everything the file holds. An import
/// ([`prepare_import`]) takes the live entries from it and nothing else.
///
/// # Limits
///
/// An export file is untrusted input, and three limits bound what reading
/// one can cost (`FORMAT.md` §10, 2026-12-11). Each is enforced before the
/// work it protects, and each is reported with a fixed message:
///
/// 1. **Size, before parsing.** A file over [`MAX_IMPORT_BYTES`] (8 MiB) is
///    [`VaultError::Malformed`] with [`IMPORT_TOO_LARGE`].
/// 2. **Argon2id parameters, before deriving.** The slot's `m_kib`/`t`/`p`
///    are used as recorded, up to a ceiling of 256 MiB, 10 passes and 16
///    lanes (`crypto::Argon2Params::check_limits`); beyond it, or with a
///    zero, the file is [`VaultError::Kdf`] with
///    [`IMPORT_KDF_PARAMS_REFUSED`] and no memory is allocated and no pass
///    run. That is deliberately not [`VaultError::WrongPassphrase`]: no
///    passphrase would ever open such a file here.
/// 3. **Entries, before returning** (and so before any merge). A payload
///    with more than [`MAX_IMPORT_ENTRIES`] (5,000) live entries is
///    [`VaultError::Malformed`] with [`IMPORT_TOO_MANY_ENTRIES`].
///    Tombstones are not counted: an import does nothing with them.
///
/// [`open_vault`] has none of these: it reads the on-device vault, which
/// has no passphrase slot and is never refused for its size.
pub fn open_vault_with_passphrase(bytes: &[u8], passphrase: &str) -> Result<VaultContents, VaultError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(VaultError::Malformed(IMPORT_TOO_LARGE.to_string()));
    }

    let file = read_file(bytes)?;

    // The first well-formed `passphrase` slot. A slot of any other type —
    // one a later version defined — is skipped here and never used.
    let slot = file
        .slots
        .iter()
        .find_map(Slot::as_passphrase)
        .ok_or(VaultError::NoPassphraseSlot)?;

    // `unwrap_key_from_passphrase` refuses out-of-range parameters itself,
    // before it derives anything (`crypto::derive_key`); all this adds is
    // the right name for that refusal.
    let vault_key = crypto::unwrap_key_from_passphrase(&slot, passphrase).map_err(|e| match e {
        crypto::CryptoError::Kdf(_) => VaultError::Kdf(IMPORT_KDF_PARAMS_REFUSED.to_string()),
        _ => VaultError::WrongPassphrase,
    })?;

    let contents = decrypt_contents(file, &vault_key).map_err(|e| match e {
        VaultError::Tampered => VaultError::WrongPassphrase,
        other => other,
    })?;

    if contents.entries.len() > MAX_IMPORT_ENTRIES {
        return Err(VaultError::Malformed(IMPORT_TOO_MANY_ENTRIES.to_string()));
    }
    Ok(contents)
}

// ---------------------------------------------------------------------
// Merge rules on import (FORMAT.md §6)
// ---------------------------------------------------------------------

/// Counts reported back to an import flow's result screen (`FORMAT.md`
/// rule 5): how many accounts were added (restored ones, and ones kept
/// beside the vault's own, included), updated (edited from the file's
/// entry, by the user's choice — an import changes an entry of the vault
/// in no other way), or skipped (already here, an older copy of an entry
/// the file holds twice — the same `id` and the same secret — or left as
/// the vault has them by the user's choice).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
}

/// What an import will do with the entries it has no question about,
/// whatever is answered: how many it adds and how many it skips
/// ([`PreparedImport::forecast`]). There is no "updated" in it because
/// there is none without an answer: an import changes an entry of the
/// vault only by the user's choice.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportForecast {
    pub added: usize,
    pub skipped: usize,
}

/// The period of a TOTP entry that gives none (`FORMAT.md` §3a): 30
/// seconds, as in an `otpauth://` link. The same number as
/// `uri::DEFAULT_PERIOD_SECS` (the two crates do not depend on one another;
/// `ffi`'s tests check that they agree).
pub const DEFAULT_PERIOD_SECS: u64 = 30;

/// The comparator behind `FORMAT.md` merge rule 2 ("no `id` match, but the
/// same `secret` + `issuer` + `account` is the same account"), as
/// [`find_duplicate`] asks it of one draft. An import asks the same
/// question of a table instead of every entry in turn
/// (`merge_state::Account`, which compares exactly these three fields).
fn matches_secret_issuer_account(entry: &Entry, secret: &str, issuer: Option<&str>, account: &str) -> bool {
    #[cfg(test)]
    tests::note_entry_compared();
    entry.secret.expose() == secret && entry.issuer.as_deref() == issuer && entry.account == account
}

/// Finds the first entry in `existing` that is the "same account" as
/// `secret`/`issuer`/`account`, per `FORMAT.md` merge rule 2 — for a caller
/// (ultimately `ffi`'s `VaultHandle::find_duplicate`, FR-AC-6) that wants
/// to check a not-yet-saved draft against the vault *before* adding it,
/// e.g. to warn "you already have this account" right after a QR scan or
/// hand-typed entry.
///
/// `existing` is a vault's *live* entries. A deleted account can never
/// match: its [`Tombstone`] has no secret, issuer or account to compare.
///
/// Deliberately takes the draft's fields as plain `&str`/`Option<&str>`
/// rather than a whole `Entry` — a not-yet-saved draft has no `id`,
/// `created_at`, etc. yet, and this function has no business requiring a
/// caller to invent placeholder values for them just to ask "does this
/// secret/issuer/account combination already exist?".
pub fn find_duplicate<'e>(
    existing: &'e [Entry],
    secret: &str,
    issuer: Option<&str>,
    account: &str,
) -> Option<&'e Entry> {
    existing
        .iter()
        .find(|e| matches_secret_issuer_account(e, secret, issuer, account))
}

/// One of the things in which a file's entry can offer something that the
/// vault's entry it is set beside has not got — the vault's entry of the
/// same `id` and secret (`FORMAT.md` §6 rule 1), or one of the same
/// account under another `id` (rule 2): everything an import says about
/// such a pair when it asks which to keep, and everything "use the file's"
/// changes. See [`offered_by_the_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Setting {
    /// The issuer — **only when the file's entry has one** (not absent, not
    /// empty) **and it is not the vault entry's.** Never named for a pair
    /// found by account: there the two issuers are the same by definition.
    Issuer,
    /// The account name — **only when the file's entry has one** (not
    /// empty) **and it is not the vault entry's.** Never named for a pair
    /// found by account, likewise.
    Account,
    /// TOTP or HOTP.
    Type,
    Algorithm,
    Digits,
    /// The period of a TOTP entry, an absent one being 30 seconds. Also
    /// named when one of the two is a TOTP entry and the other is not: one
    /// has a period and the other has none.
    Period,
    /// The counter of an HOTP entry, an absent one being 0 — **only when
    /// the file's is ahead of the vault's.** A counter that is behind, or
    /// level, is nothing the vault lacks: an old export must not offer to
    /// wind a counter back. Also named when one of the two is an HOTP
    /// entry and the other is not.
    Counter,
    /// The note — **only when the file's entry has one** (not absent, not
    /// empty) **and it is not the vault entry's.** A file that says nothing
    /// about the note does not differ in the note: most formats carry
    /// none.
    Note,
}

/// How an entry makes its codes, as the app reads it: what
/// [`Entry::code_settings`] returns, and what an import shows of each side
/// of a pair it asks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeSettings {
    pub entry_type: EntryType,
    pub algorithm: Algorithm,
    pub digits: u32,
    /// A TOTP entry's period in seconds — [`DEFAULT_PERIOD_SECS`] if the
    /// entry gives none. `None` for an HOTP entry, whatever `period` it
    /// carries: it means nothing there.
    pub period: Option<u64>,
    /// An HOTP entry's counter — 0 if the entry gives none. `None` for a
    /// TOTP entry, whatever `counter` it carries.
    pub counter: Option<u64>,
}

/// The settings in which `in_the_file` offers something `in_the_vault` has
/// not got, in the order of [`Setting`] — the one comparison an import
/// makes between two entries once it has found them to be a pair: the same
/// entry (the same `id` and secret), or the same account under another
/// `id` (the same secret, issuer and account name). The secret is not
/// looked at here.
///
/// **Empty means there is nothing to choose between the two**, which is
/// exactly when:
///
/// - the file's entry has **no issuer** — absent or empty — or exactly the
///   vault entry's, and **no account name** or exactly the vault entry's
///   (between two entries of the same account that is always so);
/// - the file's entry has the vault entry's type, algorithm and digits;
/// - for two TOTP entries, the same period (an absent one being 30);
/// - for two HOTP entries, a counter that is **not higher** than the
///   vault's (an absent one being 0);
/// - and the file's entry has **no note** — absent or empty — or exactly
///   the vault entry's note.
///
/// It is not symmetric, and is not meant to be: the question is what the
/// *file* has that the *vault* lacks. A vault entry with a note and a
/// counter of 40 lacks nothing that a file's entry without a note at
/// counter 5 has; the other way round, it would.
///
/// Everything an import does with a pair comes from this one list:
///
/// - an entry of the file with nothing to choose against the vault's entry
///   of its `id`, or against an entry the vault had of its account, is
///   **skipped** without a question;
/// - a vault entry that some entry of the file has nothing to choose
///   against is **held by the file**, and is nobody's candidate;
/// - what a question shows as differing ([`ImportConflict::differs`]) is
///   this list, never empty there;
/// - and "use the file's" ([`ConflictChoice::UseIncoming`]) sets exactly
///   the settings in this list on the vault's entry, and nothing else.
///
/// Not part of it: `favorite`, `sort`, the two dates and unknown fields.
/// And it is not [`Entry::shows_the_same_codes_as`], which is about a file
/// as written: there an absent period and a period of 30 are different.
pub fn offered_by_the_file(in_the_vault: &Entry, in_the_file: &Entry) -> Vec<Setting> {
    // Taken apart by name, so that a setting added to `CodeSettings` does
    // not compile here until it has been said what it means to offer it.
    let CodeSettings { entry_type, algorithm, digits, period, counter } = in_the_vault.code_settings();
    let theirs = in_the_file.code_settings();

    let a_counter_ahead = match (counter, theirs.counter) {
        (Some(here), Some(there)) => there > here,
        (None, None) => false,
        // One of them counts and the other does not.
        (Some(_), None) | (None, Some(_)) => true,
    };
    // A text of the file's own: one it has — not absent, not empty — that
    // is not the vault entry's. A file that says nothing offers nothing.
    let of_its_own = |theirs: Option<&str>, here: Option<&str>| match theirs {
        None | Some("") => false,
        Some(text) => here != Some(text),
    };

    [
        (Setting::Issuer, of_its_own(in_the_file.issuer.as_deref(), in_the_vault.issuer.as_deref())),
        (Setting::Account, of_its_own(Some(in_the_file.account.as_str()), Some(in_the_vault.account.as_str()))),
        (Setting::Type, entry_type != theirs.entry_type),
        (Setting::Algorithm, algorithm != theirs.algorithm),
        (Setting::Digits, digits != theirs.digits),
        (Setting::Period, period != theirs.period),
        (Setting::Counter, a_counter_ahead),
        (Setting::Note, of_its_own(in_the_file.note.as_deref(), in_the_vault.note.as_deref())),
    ]
    .into_iter()
    .filter_map(|(setting, offered)| offered.then_some(setting))
    .collect()
}

impl Entry {
    /// How this entry makes its codes, as the app reads it: an absent TOTP
    /// period is 30 seconds and an absent HOTP counter is 0 (`FORMAT.md`
    /// §3a), and a period on an HOTP entry, or a counter on a TOTP one, is
    /// not a setting at all.
    pub fn code_settings(&self) -> CodeSettings {
        let (period, counter) = match self.entry_type {
            EntryType::Totp => (Some(self.period.unwrap_or(DEFAULT_PERIOD_SECS)), None),
            EntryType::Hotp => (None, Some(self.counter.unwrap_or(0))),
        };
        CodeSettings { entry_type: self.entry_type, algorithm: self.algorithm, digits: self.digits, period, counter }
    }

    /// Takes from `in_the_file` each of `settings`, and nothing else: what
    /// [`ConflictChoice::UseIncoming`] does to the vault's entry, with the
    /// settings [`offered_by_the_file`] named for the pair.
    ///
    /// A setting that is not named is not touched — not its value and not
    /// the way it is written (an absent period stays absent). The entry's
    /// `id` and secret, its `favorite` and `sort`, its `created_at`, its
    /// unknown fields — and its names, its note and its counter, where the
    /// file's were not offered — are as they were.
    fn take_settings_from(&mut self, in_the_file: &Entry, settings: &[Setting]) {
        for setting in settings {
            match setting {
                Setting::Issuer => self.issuer.clone_from(&in_the_file.issuer),
                Setting::Account => self.account.clone_from(&in_the_file.account),
                Setting::Type => self.entry_type = in_the_file.entry_type,
                Setting::Algorithm => self.algorithm = in_the_file.algorithm,
                Setting::Digits => self.digits = in_the_file.digits,
                Setting::Period => self.period = in_the_file.period,
                Setting::Counter => self.counter = in_the_file.counter,
                Setting::Note => self.note.clone_from(&in_the_file.note),
            }
        }
    }
}

/// What the user chose for one [`ImportConflict`]: an entry of the file
/// that the vault already has — as the same entry, or as the same account
/// under another `id` — where the file's offers something the vault's has
/// not got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictChoice {
    /// The vault's entry stays as it is and the file's is not imported.
    /// Counted as skipped.
    KeepExisting,
    /// The vault's entry is **edited**: it takes from the file's entry
    /// exactly the settings the conflict names as differing
    /// ([`ImportConflict::differs`]) — and its `updated_at` becomes the
    /// time of the import. Nothing else of it changes: its `id` and its
    /// secret, its `favorite` and `sort`, its `created_at`, its unknown
    /// fields stay, and so do its names and its note where the file has
    /// none, and its counter where the file's is not ahead. Nothing else
    /// of the file's entry is taken: not its `id`, its dates or its
    /// unknown fields (someone who wants the file's entry whole keeps
    /// both). Counted as updated.
    ///
    /// If this is chosen for more than one entry of the file against the
    /// same vault entry, the first edits it and each later one is added
    /// beside it instead, as [`ConflictChoice::KeepBoth`] would (counted
    /// as added): one entry of a file does not undo what another has just
    /// been used for.
    UseIncoming,
    /// The vault's entry stays as it is and the file's is added beside it,
    /// whole — under its own `id`, brought back over its tombstone if that
    /// `id` was deleted here; or **under a new `id`** if its own is live
    /// here, which it always is when the pair is the same entry. Counted
    /// as added.
    KeepBoth,
}

/// An entry of an imported file that the vault already had, and that
/// offers something the vault's entry has not got: the same entry — the
/// same `id` and secret — or the same account — the same secret, issuer
/// and account name — under another `id`. The import does nothing with it
/// until the user has said which to keep ([`ConflictChoice`]).
///
/// It holds no secret, and nothing of either entry but how its codes are
/// made: the names and the file's note are read from the file's entry
/// ([`PreparedImport::incoming_of`]). Between two entries of the same
/// account those names are the vault entry's too; between two copies of
/// the same entry they need not be: `differs` names a name the file has
/// that is not the vault's, and a name the file's entry lacks is simply
/// absent there, whatever the vault's is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportConflict {
    /// The `id` of the vault's entry.
    pub existing_id: Uuid,
    /// The vault entry's settings.
    pub existing: CodeSettings,
    /// The file entry's settings. (All of them, as the file has them —
    /// also where they are not offered: a counter that is behind the
    /// vault's is shown here as it is, and is not in `differs`.)
    pub incoming: CodeSettings,
    /// What the file's entry offers that the vault's has not got
    /// ([`offered_by_the_file`]) — what there is to show for this pair,
    /// and exactly what [`ConflictChoice::UseIncoming`] would change.
    /// Never empty: a pair with nothing to choose is not a conflict.
    pub differs: Vec<Setting>,
    /// Where the vault's entry is among the vault's live entries.
    position: usize,
    /// Which of the import's entries the file's is.
    index: usize,
}

/// Why [`PreparedImport::apply`] did nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    /// One choice is needed for each conflict, in their order.
    #[error("the import asks about {expected} accounts and was given {got} answers")]
    WrongChoiceCount { expected: usize, got: usize },
    /// The vault is seen not to be the one the import was prepared
    /// against: it has another number of live entries or of tombstones, or
    /// a position the import names no longer holds an entry of the `id` it
    /// had. (That is all that is looked at — see [`PreparedImport::apply`].)
    #[error("the vault has changed since the import was read")]
    VaultChanged,
}

/// How an entry of the file comes in, if it comes in — decided by what the
/// vault holds under its `id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComesIn {
    /// Its `id` is new here: as it is.
    AsItIs,
    /// Its `id` was deleted here (rule 3): under that `id`, over its
    /// tombstone, as changed now.
    Restored,
    /// Its `id` is not its to come in under: under a new `id`. Either the
    /// `id` is live here, on an entry that stays; or the file holds that
    /// `id` with more than one secret, and gives it to another of them
    /// (the first in the file's order).
    UnderANewId,
}

/// What an import will do with one entry of the file. Decided once, by
/// [`prepare_import`], against the vault as it was; nothing a choice does
/// changes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Not imported, and not asked about: nothing the vault's entry of its
    /// `id` has not got (rule 1), nothing an entry the vault had of its
    /// account has not got (rules 1 and 2), or an older copy of an entry
    /// the file holds more than once — under one `id`, with one secret.
    Skipped,
    /// New here: added.
    Added(ComesIn),
    /// The vault's entry at `position` is the same entry, or the same
    /// account, and the file's offers something it has not got: the
    /// user's to decide. `comes_in` for the case that both are kept.
    Asks { position: usize, comes_in: ComesIn },
}

/// An import that has been read and decided, and not yet done: the entries
/// of the file, what will happen to each, and the questions it has for the
/// user (`FORMAT.md` §6). Made by [`prepare_import`]; carried out by
/// [`PreparedImport::apply`].
///
/// **It holds the file's seeds** — every entry of the import, until it is
/// dropped. Each is overwritten then (an entry's secret is a
/// [`SecretString`]), and [`PreparedImport::wipe_secrets`] overwrites them
/// all at once, where they are, without waiting for that. No secret is
/// inline in this struct: moving it copies pointers. (It cannot be cloned:
/// there is one copy of an import's seeds, and this is it.)
#[derive(Debug)]
pub struct PreparedImport {
    /// The file's entries, in the file's order.
    entries: Vec<Entry>,
    /// What happens to each of `entries`.
    verdicts: Vec<Verdict>,
    /// The entries the user is asked about, in the file's order.
    conflicts: Vec<ImportConflict>,
    /// What the import does apart from those.
    forecast: ImportForecast,
    /// How many live entries and tombstones the vault had, and the `id` at
    /// every position a verdict names: what [`PreparedImport::apply`]
    /// checks before it believes the positions.
    live_before: usize,
    tombstones_before: usize,
    positions_named: Vec<(usize, Uuid)>,
}

/// Reads `incoming` — the live entries of an imported file — against
/// `existing` and decides, per `FORMAT.md` §6, what the import will do with
/// each. Nothing is changed; [`PreparedImport::apply`] does that, once the
/// user has answered whatever the import has to ask
/// ([`PreparedImport::conflicts`]).
///
/// Whose rules these are (`FORMAT.md` §10 has the record):
///
/// - **An import adds and restores; it never deletes** — decided by the
///   owner, 2026-12-11.
/// - **Where the file holds something the vault already has, and the two
///   differ, the import asks which to keep** — decided by the owner,
///   2026-12-12: first of an account the file holds under another `id`,
///   then of an entry it holds under the same `id` as well.
/// - **An import changes an entry of the vault only through an answer,
///   and `updated_at` decides nothing between the vault and the file** —
///   chosen while implementing those decisions, and accepted by the owner
///   on 2026-12-13: a copy that offers nothing brings nothing, not its
///   star, its place, its dates or its unknown fields.
/// - **What "differ" means** — the import asks only when the file's entry
///   offers something the vault's has not got ([`offered_by_the_file`]),
///   and "use the file's" changes exactly that — and how an entry found by
///   its `id` is dealt with, as written out below, were chosen while those
///   decisions were being implemented, and accepted by the owner on
///   2026-12-13.
/// - **A file that holds one `id` twice loses no secret by it** — decided
///   by the owner, 2026-12-13: with different secrets the two are
///   different accounts and both are considered, the second coming in
///   under a new `id`; with the same secret the newer one stands (so an
///   older copy under other names, or with other settings, is still
///   passed over with a count). Which of the secrets has the `id`, and
///   that of copies dated alike the earliest in the file stands, were
///   chosen while implementing that.
///
/// # A file that holds an `id` more than once
///
/// No file this crate writes does, and no importer of another format
/// produces one. For a file from elsewhere:
///
/// - Entries of the file with one `id` **and one secret** (compared as
///   stored) are one entry held more than once. Only the one with the
///   newest `updated_at` is considered (the earliest in the file, if they
///   are equal); the others are skipped.
/// - Entries with one `id` and **different secrets** are different
///   entries, and every one of them is considered. At most one of them is
///   "the entry of that `id`": where the `id` is live here, the one with
///   the vault entry's secret (rule 1); where it is not, the one with the
///   secret of the **first entry of the file, in the file's order, that
///   has that `id`**. The others are dealt with as rule 1 deals with
///   another secret under a live `id`: they go by rule 2, and if they come
///   in, they come in under a new `id`.
///
/// So every secret the file holds is the secret of an entry that is
/// considered ([`merge_state::Copies`]).
///
/// Then, for each entry considered, in the file's order:
///
/// 1. **Its `id` is a live entry here.**
///    - *With the same secret, it is the same entry.* If the file's copy
///      offers nothing the vault's has not got, it is skipped — whichever
///      was changed later, and whatever else differs: its dates, its
///      `favorite` and `sort` and its unknown fields are not compared and
///      not taken. It is skipped, too, if the vault already has its
///      version elsewhere: an entry rule 2 would measure it against, with
///      nothing to choose. Otherwise it is an [`ImportConflict`] with the
///      vault's entry of that `id`.
///    - *With another secret, it is another entry.* A secret is never
///      changed once an entry exists, so the file's entry is not the
///      vault's, whatever its `id` says. It goes on to rule 2, like an
///      entry whose `id` is not live here. No answer can take a secret
///      out of the vault.
///
///    Either way, **an entry whose `id` is live here never comes in under
///    that `id`**: the vault's entry keeps it. If the file's entry is
///    added — it is another entry, or the user chose to keep both — it is
///    given a new one. (So is an entry whose `id` is not live here and
///    which the file gives to another of its secrets — above.)
/// 2. **The vault already had the same account** — entries with the same
///    `secret` + `issuer` + `account` that were live **before the import**
///    and are not themselves in the file (the same entry as one of the
///    file's, by rule 1). So the entries of one file are never measured
///    against each other, and an entry the file holds under the vault
///    entry's own `id` is that entry, and not what the file's other
///    entries are measured against. Of those:
///    - if there is **nothing to choose** between one of them and the
///      file's entry ([`offered_by_the_file`] is empty), the file's entry
///      is skipped;
///    - otherwise its *candidates* are the ones the file does not itself
///      hold: those against which **no** entry of the file has nothing to
///      choose. A vault entry whose version is in the file is that entry
///      of the file; the file's other entries of the account are its other
///      accounts of that name, and come in. With no candidate left the
///      entry is added;
///    - otherwise it is an [`ImportConflict`] with the first candidate in
///      the vault's order, settled by a [`ConflictChoice`].
/// 3. **Its `id` is an entry that was deleted here** (there is a
///    [`Tombstone`] for it), and it comes in under that `id` — it is added,
///    or the user chose to keep both, and it is the entry the file has
///    that `id` for. It is restored, whatever the
///    timestamps say: the tombstone is removed and the entry is live
///    again, with its `updated_at` set to the time of the import if that
///    is later than its own — it changed here, now. Counted as added.
///
///    Tombstones in the imported file take no part at all: the caller does
///    not pass them, they delete nothing, they are not kept, and they are
///    not counted. The tombstones already in `existing` are left as they
///    are, except for the ones restored entries replace.
/// 4. Entries imported from a third-party app always get a new `id` —
///    **this is the caller's responsibility**, applied *before* calling this
///    function (a plain, pure function has no way to know whether
///    `incoming` came from another Ferrum vault file or a third-party
///    importer). The `import` crate assigns fresh `Uuid::new_v4()` ids to
///    everything it produces, so rule 1 never applies to such an entry.
/// 5. [`PreparedImport::apply`] returns a [`MergeReport`] of what
///    happened, for the import result screen;
///    [`PreparedImport::forecast`] says beforehand what will, apart from
///    the conflicts.
///
/// An entry none of rules 1–3 applies to is added.
///
/// # Cost
///
/// Linear in the number of entries, whatever they are: each incoming entry
/// is looked up by id, by account and by settings in tables built once
/// ([`merge_state::Copies`], [`merge_state::Before`],
/// [`merge_state::InTheFile`]), never by walking the vault or the file —
/// including a vault that holds thousands of entries of one account, which
/// it now can, and a file whose entries all have one `id`. "Nothing to
/// choose" is not an
/// equality (a counter may be behind, a note may be missing), so the tables
/// are not sets of settings: for each kind of entry they keep the highest
/// counter the vault has and the lowest the file has, overall and for each
/// note. It runs with the vault locked against every other call, and an
/// import is a file somebody else made: until 2026-12-11 each incoming
/// entry was compared with every live one, and a 5,000-account file of
/// long, nearly equal names held the vault for seconds.
pub fn prepare_import(existing: &VaultContents, incoming: Vec<Entry>) -> PreparedImport {
    // What the file holds under each of its ids: which of several copies
    // of one entry — one id, one secret — is the one considered, and which
    // secret an id that the file uses for more than one has.
    let mut copies = merge_state::Copies::default();
    for (index, entry) in incoming.iter().enumerate() {
        copies.add(index, entry);
    }

    // What the file holds, entry by entry that is considered: asked of
    // below, for each entry of the vault, to say whether the file has that
    // entry's version of its account.
    let mut in_the_file = merge_state::InTheFile::default();
    for (index, entry) in incoming.iter().enumerate() {
        if copies.is_considered(index, entry) {
            in_the_file.add(entry);
        }
    }

    // Whether the file has an entry of the vault as the same entry: under
    // its id, with its secret. (Another secret under that id is another
    // entry; if the file has that id for other secrets only, the vault's
    // entry is measured against like any other.)
    let before = merge_state::Before::of(&existing.entries, |in_the_vault| copies.holds(in_the_vault), &in_the_file);
    drop(in_the_file);
    let deleted_here: HashSet<Uuid> = existing.tombstones.iter().map(|tombstone| tombstone.id).collect();

    let mut verdicts = Vec::with_capacity(incoming.len());
    let mut conflicts = Vec::new();
    let mut forecast = ImportForecast::default();
    let mut positions_named = Vec::new();

    for (index, entry) in incoming.iter().enumerate() {
        // An older copy of an entry the file holds more than once: the
        // same id and the same secret. (Another secret under that id is
        // another entry, and is considered.)
        if !copies.is_considered(index, entry) {
            verdicts.push(Verdict::Skipped);
            forecast.skipped += 1;
            continue;
        }

        // Rule 1: is its id a live entry here — and if so, the same entry,
        // or another one that happens to have that id?
        let by_id = before.by_id(entry);
        // An id that is live here stays with the vault's entry: whatever
        // comes in from the file under it gets a new one. So does an entry
        // whose id the file gives to another of its secrets: an id comes
        // in on one entry. Otherwise rule 3 applies if the id was deleted
        // here.
        let comes_in = match by_id {
            merge_state::ById::TheSameEntry(_) | merge_state::ById::AnotherEntry => ComesIn::UnderANewId,
            merge_state::ById::NotLive if !copies.has_its_id(entry) => ComesIn::UnderANewId,
            merge_state::ById::NotLive if deleted_here.contains(&entry.id) => ComesIn::Restored,
            merge_state::ById::NotLive => ComesIn::AsItIs,
        };

        // The pair to ask about, if there is one: the vault's entry and
        // what the file's offers that it has not got.
        let asks = match by_id {
            // The same entry. Nothing offered: skipped. Something offered,
            // and the vault has that version elsewhere — an entry of the
            // file's account, not itself in the file, with nothing to
            // choose: skipped as well. Otherwise it is asked about,
            // against the vault's entry of its id.
            merge_state::ById::TheSameEntry(position) => {
                let (existing_id, existing_settings, differs) = before.set_beside(position, entry);
                let has_it_elsewhere =
                    || matches!(before.candidate_for(entry), merge_state::Candidate::NothingToChoose);
                (!differs.is_empty() && !has_it_elsewhere()).then_some((position, existing_id, existing_settings, differs))
            }
            // Rule 2: no entry here is this one — does the file's entry
            // offer anything the vault's entries of its account have not
            // got? Asked of tables, not of every entry in turn.
            merge_state::ById::AnotherEntry | merge_state::ById::NotLive => match before.candidate_for(entry) {
                merge_state::Candidate::None => {
                    verdicts.push(Verdict::Added(comes_in));
                    forecast.added += 1;
                    continue;
                }
                merge_state::Candidate::NothingToChoose => None,
                merge_state::Candidate::Ask(position) => {
                    let (existing_id, existing_settings, differs) = before.set_beside(position, entry);
                    Some((position, existing_id, existing_settings, differs))
                }
            },
        };

        match asks {
            None => {
                verdicts.push(Verdict::Skipped);
                forecast.skipped += 1;
            }
            Some((position, existing_id, existing_settings, differs)) => {
                verdicts.push(Verdict::Asks { position, comes_in });
                positions_named.push((position, existing_id));
                conflicts.push(ImportConflict {
                    existing_id,
                    existing: existing_settings,
                    incoming: entry.code_settings(),
                    differs,
                    position,
                    index,
                });
            }
        }
    }

    PreparedImport {
        entries: incoming,
        verdicts,
        conflicts,
        forecast,
        live_before: existing.entries.len(),
        tombstones_before: existing.tombstones.len(),
        positions_named,
    }
}

impl PreparedImport {
    /// The entries of the file that the user has to decide about, in the
    /// file's order: one [`ConflictChoice`] is needed for each. Empty for
    /// an import that asks nothing.
    pub fn conflicts(&self) -> &[ImportConflict] {
        &self.conflicts
    }

    /// The file's entry a conflict is about: where its names and its note
    /// are read from. (Between two entries of one account its issuer and
    /// account are the vault entry's too; between two copies of one entry
    /// they are the file's: `differs` names one where the file has a name
    /// that is not the vault's, and a name the file lacks is absent here
    /// whatever the vault's is.)
    pub fn incoming_of(&self, conflict: &ImportConflict) -> &Entry {
        &self.entries[conflict.index]
    }

    /// What the import will do **apart from the conflicts**: how many of
    /// the file's entries it adds and how many it skips, whatever is
    /// chosen. (None is "updated": an entry of the vault changes only by
    /// an answer.) With no conflicts, this is what
    /// [`PreparedImport::apply`] will report.
    pub fn forecast(&self) -> ImportForecast {
        self.forecast
    }

    /// The file's entries, in the file's order — every one of them, whether
    /// or not it will be imported.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Overwrites the secret of every entry of the file **where it is**,
    /// now, without waiting for this to be dropped — for the moment the
    /// import is abandoned or the vault is locked. What is left is good for
    /// nothing but being dropped.
    pub fn wipe_secrets(&mut self) {
        for entry in &mut self.entries {
            entry.secret.zeroize();
        }
    }

    /// Carries the import out: returns `existing` with the file's entries
    /// merged into it as [`prepare_import`] decided and as `choices` say —
    /// one for each of [`PreparedImport::conflicts`], in that order —
    /// together with what happened. `now` is the time of the import, in
    /// Unix seconds; this crate has no clock.
    ///
    /// `existing` must be the vault the import was prepared against,
    /// unchanged. **That is the caller's to guarantee.** Three things are
    /// checked, cheaply, and a vault that fails one is refused
    /// ([`ImportError::VaultChanged`]): the number of live entries, the
    /// number of tombstones, and that every position the import names — an
    /// entry it asks about — still holds an entry with the `id` it had.
    /// What the entries hold is not looked at: one changed where it stands
    /// passes. The wrong number of choices is refused too. A refusal has
    /// changed nothing: `existing` is not modified in any case, and
    /// neither is this import.
    ///
    /// The choices are applied in the file's order. Several entries of the
    /// file may be in conflict with the same vault entry — each was
    /// measured against that entry as it was before the import. If
    /// [`ConflictChoice::UseIncoming`] is chosen for more than one of
    /// them, the first edits the vault's entry and each later one is added
    /// beside it, exactly as [`ConflictChoice::KeepBoth`] would, and is
    /// counted as added: what the first was used for is not undone by the
    /// second.
    ///
    /// An entry that comes in while its own `id` is live here — or while
    /// the file gives that `id` to another of its secrets — comes in
    /// under a new one: an `id` nothing uses — no live entry and no
    /// tombstone of the vault, no entry of the file that was handed to
    /// [`prepare_import`] (however many of them share one), no entry given
    /// one before it ([`merge_state::NewIds`]).
    ///
    /// Nothing else of `existing` changes: its `vault_id` and everything it
    /// carries are returned as they are, and no entry that was live in it
    /// is gone from the result — nor is any entry's secret. Nothing of the
    /// imported file other than its live entries (each with its own
    /// unknown fields) is taken.
    pub fn apply(
        &self,
        existing: &VaultContents,
        choices: &[ConflictChoice],
        now: i64,
    ) -> Result<(VaultContents, MergeReport), ImportError> {
        if choices.len() != self.conflicts.len() {
            return Err(ImportError::WrongChoiceCount { expected: self.conflicts.len(), got: choices.len() });
        }
        let still_there = |(position, id): &(usize, Uuid)| existing.entries.get(*position).is_some_and(|e| e.id == *id);
        if existing.entries.len() != self.live_before
            || existing.tombstones.len() != self.tombstones_before
            || !self.positions_named.iter().all(still_there)
        {
            return Err(ImportError::VaultChanged);
        }

        let mut report = MergeReport::default();
        let mut merged = merge_state::Merged::of(&existing.entries);
        let mut restored: HashSet<Uuid> = HashSet::new();
        // Made the first time an entry needs a new id, and not before.
        let mut new_ids: Option<merge_state::NewIds> = None;
        // The vault entries an entry of this file has been used for
        // already, by the user's choice.
        let mut edited_from_the_file: HashSet<usize> = HashSet::new();
        // Each question with its answer, in the file's order — the order
        // the verdicts that ask come in.
        let mut answers = self.conflicts.iter().zip(choices);

        for (entry, verdict) in self.entries.iter().zip(&self.verdicts) {
            // Either the entry is dealt with here, or it is added below —
            // `comes_in` saying under which id.
            let comes_in = match *verdict {
                Verdict::Skipped => {
                    report.skipped += 1;
                    continue;
                }
                Verdict::Added(comes_in) => comes_in,
                Verdict::Asks { position, comes_in } => match answers.next() {
                    Some((_, ConflictChoice::KeepBoth)) => comes_in,
                    // The vault's entry takes the settings the question
                    // showed as differing, and nothing else — once. If an
                    // earlier entry of this file has been used for it
                    // already, this one comes in beside it instead.
                    Some((conflict, ConflictChoice::UseIncoming)) if edited_from_the_file.insert(position) => {
                        merged.take_settings(position, entry, &conflict.differs, now);
                        report.updated += 1;
                        continue;
                    }
                    Some((_, ConflictChoice::UseIncoming)) => comes_in,
                    // (There is a choice for every conflict: counted above.)
                    Some((_, ConflictChoice::KeepExisting)) | None => {
                        report.skipped += 1;
                        continue;
                    }
                },
            };

            let mut entry = entry.clone();
            match comes_in {
                ComesIn::AsItIs => {}
                // Rule 3: the entry was deleted here. Importing it is how
                // the user asks for it back — changed here, now.
                ComesIn::Restored => {
                    restored.insert(entry.id);
                    entry.updated_at = entry.updated_at.max(now);
                }
                // Its id is live here, on an entry that stays — or is
                // another entry's in the file it came from.
                ComesIn::UnderANewId => {
                    let given = entry.id;
                    let ids = new_ids
                        .get_or_insert_with(|| merge_state::NewIds::after(given, &existing.entries, &existing.tombstones, &self.entries));
                    entry.id = ids.give();
                }
            }
            merged.add(entry);
            report.added += 1;
        }

        // Everything of `existing` but its entries is returned as it is —
        // and its tombstones too, except those of the entries that came
        // back.
        let mut tombstones = existing.tombstones.clone();
        if !restored.is_empty() {
            tombstones.retain(|tombstone| !restored.contains(&tombstone.id));
        }
        let result = VaultContents {
            vault_id: existing.vault_id,
            entries: merged.into_entries(),
            tombstones,
            carried: existing.carried.clone(),
        };

        Ok((result, report))
    }
}

/// The two views of a vault's live entries an import works through, each
/// with the tables that make every lookup a single step: the vault as it
/// was before the import ([`Before`], which is only ever read), and the
/// vault as the import leaves it ([`Merged`], which is only ever written
/// to, one entry at a time). And two views of the file's own entries:
/// what it holds under each of its ids ([`Copies`]) — which of several
/// copies of one entry is the one considered, and which entry has an id
/// the file uses for more than one — and what it holds of each account
/// ([`InTheFile`]), to say which of the vault's entries it holds too.
/// ([`NewIds`] hands out the ids of entries that cannot come in under
/// their own.)
///
/// A module of its own so that the import above *cannot* walk the entries:
/// the lists are private here, and what this module offers is a lookup by
/// id, a lookup by account and settings, and ways to change one entry. That
/// an import costs time in proportion to its size, not to its size times
/// the vault's, is then a property of this interface rather than of how
/// carefully the loops were written.
///
/// # How "nothing to choose" is looked up
///
/// [`offered_by_the_file`] is the definition; the tables here answer the
/// two questions an import asks with it without comparing entry with
/// entry. Between a vault entry and a file entry there is nothing to choose
/// when they are of one [`Kind`] — the same account, type, algorithm,
/// digits and period — and the file's counter is not higher, and the
/// file's note is empty or the vault's own. So:
///
/// - *"Has the vault an entry this file entry adds nothing to?"*
///   ([`Before`]): for each kind, the **highest** counter among the vault's
///   entries, and the highest among those with each note. A file entry
///   without a note needs the first to be at least its own counter; one
///   with a note, the second, under that note.
/// - *"Does the file hold this vault entry's version?"* ([`InTheFile`]):
///   for each kind, the **lowest** counter among the file's entries with
///   no note, and the lowest among those with each note. A vault entry is
///   held if either the first, or the second under its own note, is at
///   most its counter.
///
/// (A TOTP entry has no counter; it is looked up as if at 0.)
mod merge_state {
    use super::{offered_by_the_file, Algorithm, CodeSettings, Entry, EntryType, HashMap, HashSet, Setting, Tombstone, Uuid};

    /// What makes two entries "the same account" (`FORMAT.md` §6 rule 2):
    /// the same secret, issuer and account name — exactly what
    /// `matches_secret_issuer_account` compares. Borrowed from the entries
    /// themselves: no copy of a secret is made to index it. (The table
    /// hashes it with a key that is random per table, as every `HashMap`
    /// does, so a file cannot be written to make the lookups slow.)
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    struct Account<'a> {
        secret: &'a str,
        issuer: Option<&'a str>,
        account: &'a str,
    }

    impl<'a> Account<'a> {
        fn of(entry: &'a Entry) -> Self {
            Account { secret: entry.secret.expose(), issuer: entry.issuer.as_deref(), account: &entry.account }
        }
    }

    /// Everything in which two entries must be *equal* for there to be
    /// nothing to choose between them: the account, and the type,
    /// algorithm, digits and period. (What is left — the counter and the
    /// note — is compared one way only; see [`read`].)
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    struct Kind<'a> {
        account: Account<'a>,
        entry_type: EntryType,
        algorithm: Algorithm,
        digits: u32,
        period: Option<u64>,
    }

    /// An entry's kind, its counter as it is compared — an HOTP entry's
    /// counter, an absent one being 0; 0 for a TOTP entry, which has none —
    /// and its note, an absent one being the empty text.
    fn read<'a>(entry: &'a Entry) -> (Kind<'a>, u64, &'a str) {
        // Taken apart by name: a setting added to `CodeSettings` has to be
        // put somewhere here before this compiles.
        let CodeSettings { entry_type, algorithm, digits, period, counter } = entry.code_settings();
        let kind = Kind { account: Account::of(entry), entry_type, algorithm, digits, period };
        (kind, counter.unwrap_or(0), entry.note.as_deref().unwrap_or(""))
    }

    /// What the file holds under each of its ids (`FORMAT.md` §6, "A file
    /// that holds an `id` more than once"). No file this crate writes
    /// holds an id twice; this is what one from elsewhere means.
    ///
    /// - Entries with one id **and one secret** are one entry held more
    ///   than once: the one *considered* is the one with the newest
    ///   `updated_at`, and of equals the earliest in the file. The others
    ///   are skipped.
    /// - Entries with one id and **different secrets** are different
    ///   entries, each considered. The id is one entry's all the same: it
    ///   *has its id* if its secret is that of the first entry of the
    ///   file, in the file's order, with that id. (Where the id is live in
    ///   the vault this is not asked: the vault's entry has it, and says
    ///   by its own secret which of the file's is the same entry —
    ///   [`Before::by_id`].)
    ///
    /// So no secret of the file is passed over: every one of them is the
    /// secret of an entry that is considered. (Until 2026-12-13 one entry
    /// was considered for each id, and a second account under an id was
    /// skipped unseen.)
    ///
    /// Two tables, each asked by one lookup: a file whose every entry has
    /// the same id — with one secret, or with a secret each — costs one
    /// step an entry, like any other. The secrets are borrowed from the
    /// entries; no copy of one is made to index it.
    #[derive(Default)]
    pub(super) struct Copies<'a> {
        /// For each id and secret the file has together: which of its
        /// entries is the one considered, and when that one was changed.
        considered: HashMap<(Uuid, &'a str), (usize, i64)>,
        /// For each id: the secret of the first entry of the file that has
        /// it.
        has_the_id: HashMap<Uuid, &'a str>,
    }

    impl<'a> Copies<'a> {
        /// Takes note of the entry at `index` of the file. To be called
        /// for every entry, in the file's order.
        pub(super) fn add(&mut self, index: usize, entry: &'a Entry) {
            use std::collections::hash_map::Entry as Slot;
            step();
            let secret = entry.secret.expose().as_str();
            self.has_the_id.entry(entry.id).or_insert(secret);
            match self.considered.entry((entry.id, secret)) {
                Slot::Vacant(slot) => {
                    slot.insert((index, entry.updated_at));
                }
                // Only a newer copy takes an earlier one's place: of
                // equals, the earliest in the file stands.
                Slot::Occupied(mut slot) => {
                    if entry.updated_at > slot.get().1 {
                        slot.insert((index, entry.updated_at));
                    }
                }
            }
        }

        /// Whether `entry`, the entry at `index` of the file, is the one
        /// considered of the entries with its id and its secret.
        pub(super) fn is_considered(&self, index: usize, entry: &Entry) -> bool {
            self.considered.get(&(entry.id, entry.secret.expose().as_str())).is_some_and(|(considered, _)| *considered == index)
        }

        /// Whether the file gives `entry`'s id to `entry` — an entry of the
        /// file: the first entry of the file with that id has its secret.
        pub(super) fn has_its_id(&self, entry: &Entry) -> bool {
            self.has_the_id.get(&entry.id).is_some_and(|secret| *secret == entry.secret.expose().as_str())
        }

        /// Whether the file holds `in_the_vault` — an entry of the vault —
        /// as the same entry: under its id, with its secret.
        pub(super) fn holds(&self, in_the_vault: &Entry) -> bool {
            self.considered.contains_key(&(in_the_vault.id, in_the_vault.secret.expose().as_str()))
        }
    }

    /// What the file holds: every entry of it that is considered, by kind,
    /// with the lowest counter among those without a note and among those
    /// with each note.
    #[derive(Default)]
    pub(super) struct InTheFile<'a> {
        lowest_without_a_note: HashMap<Kind<'a>, u64>,
        lowest_with_note: HashMap<(Kind<'a>, &'a str), u64>,
    }

    impl<'a> InTheFile<'a> {
        /// Takes note of one entry of the file.
        pub(super) fn add(&mut self, entry: &'a Entry) {
            step();
            let (kind, counter, note) = read(entry);
            let lowest = if note.is_empty() {
                self.lowest_without_a_note.entry(kind).or_insert(counter)
            } else {
                self.lowest_with_note.entry((kind, note)).or_insert(counter)
            };
            *lowest = (*lowest).min(counter);
        }

        /// Whether some entry of the file has nothing to choose against
        /// `in_the_vault`: the file holds that entry's version of its
        /// account.
        fn holds(&self, in_the_vault: &Entry) -> bool {
            let (kind, counter, note) = read(in_the_vault);
            let not_ahead = |lowest: Option<&u64>| lowest.is_some_and(|lowest| *lowest <= counter);
            not_ahead(self.lowest_without_a_note.get(&kind))
                || (!note.is_empty() && not_ahead(self.lowest_with_note.get(&(kind, note))))
        }
    }

    /// What the vault already had of an incoming entry's account.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Candidate {
        /// Nothing to measure it against: the vault had no entry of its
        /// account, or the file holds every one it had.
        None,
        /// An entry it adds nothing to.
        NothingToChoose,
        /// Entries the file does not hold, none of which has everything it
        /// has. The position of the first, in the vault's order.
        Ask(usize),
    }

    /// What the vault has under an incoming entry's id.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum ById {
        /// No live entry.
        NotLive,
        /// A live entry with the incoming entry's secret, at this
        /// position: the two are copies of one entry.
        TheSameEntry(usize),
        /// A live entry with another secret: another entry, whatever the
        /// id says.
        AnotherEntry,
    }

    /// The live entries of a vault as they were before an import, indexed.
    pub(super) struct Before<'a> {
        entries: &'a [Entry],
        /// The position of the first live entry with each id.
        by_id: HashMap<Uuid, usize>,
        /// Among the entries an incoming one is measured against, for each
        /// kind: the highest counter of any of them…
        highest: HashMap<Kind<'a>, u64>,
        /// …and of those with each note.
        highest_with_note: HashMap<(Kind<'a>, &'a str), u64>,
        /// For each account, the first of those entries, in the vault's
        /// order, that the file does not itself hold.
        first_to_ask_about: HashMap<Account<'a>, usize>,
    }

    impl<'a> Before<'a> {
        /// The live entries of a vault, indexed: one step for each of
        /// them. `is_in_the_file` says whether the file being imported has
        /// an entry of the vault as the same entry — under its id, with
        /// its secret; such an entry is found by its id and is not
        /// measured against. (Of several live entries with one id — which
        /// no vault this crate opens has — only the first is the one found
        /// by that id.) `in_the_file` is what the file holds.
        pub(super) fn of(entries: &'a [Entry], is_in_the_file: impl Fn(&Entry) -> bool, in_the_file: &InTheFile<'_>) -> Self {
            let mut before = Before {
                entries,
                by_id: HashMap::with_capacity(entries.len()),
                highest: HashMap::new(),
                highest_with_note: HashMap::new(),
                first_to_ask_about: HashMap::new(),
            };
            for (position, entry) in entries.iter().enumerate() {
                step();
                let found_by_its_id = *before.by_id.entry(entry.id).or_insert(position) == position;
                if found_by_its_id && is_in_the_file(entry) {
                    continue;
                }
                let (kind, counter, note) = read(entry);
                let highest = before.highest.entry(kind).or_insert(counter);
                *highest = (*highest).max(counter);
                let highest = before.highest_with_note.entry((kind, note)).or_insert(counter);
                *highest = (*highest).max(counter);
                if !in_the_file.holds(entry) {
                    before.first_to_ask_about.entry(kind.account).or_insert(position);
                }
            }
            before
        }

        /// What the vault has under `entry`'s id — `entry` being an entry
        /// of the file.
        pub(super) fn by_id(&self, entry: &Entry) -> ById {
            step();
            match self.by_id.get(&entry.id) {
                None => ById::NotLive,
                Some(position) if self.entries[*position].secret == entry.secret => ById::TheSameEntry(*position),
                Some(_) => ById::AnotherEntry,
            }
        }

        /// What the vault already had of `entry`'s account, as far as
        /// `entry` — an entry of the file — is concerned.
        pub(super) fn candidate_for(&self, entry: &Entry) -> Candidate {
            step();
            let (kind, counter, note) = read(entry);
            // An entry it adds nothing to: of its kind, with a counter at
            // least its own, and — if it has a note — with that note.
            let highest = match note {
                "" => self.highest.get(&kind),
                note => self.highest_with_note.get(&(kind, note)),
            };
            if highest.is_some_and(|highest| *highest >= counter) {
                return Candidate::NothingToChoose;
            }
            match self.first_to_ask_about.get(&kind.account) {
                Some(position) => Candidate::Ask(*position),
                None => Candidate::None,
            }
        }

        /// The entry at `position` beside `entry`, an entry of the file:
        /// its id, its settings, and what the file's entry offers that it
        /// has not got.
        pub(super) fn set_beside(&self, position: usize, entry: &Entry) -> (Uuid, CodeSettings, Vec<Setting>) {
            step();
            let existing = &self.entries[position];
            (existing.id, existing.code_settings(), offered_by_the_file(existing, entry))
        }
    }

    /// The live entries of a vault as an import leaves them.
    pub(super) struct Merged {
        entries: Vec<Entry>,
    }

    impl Merged {
        /// The live entries of a vault, copied: one step for each of them.
        pub(super) fn of(existing: &[Entry]) -> Self {
            let mut entries = Vec::with_capacity(existing.len());
            for entry in existing {
                step();
                entries.push(entry.clone());
            }
            Merged { entries }
        }

        /// Edits the entry at `position`: it takes `settings` from
        /// `in_the_file`, and is changed at `now`. Nothing else of it is
        /// touched, and nothing else of `in_the_file` is taken.
        pub(super) fn take_settings(&mut self, position: usize, in_the_file: &Entry, settings: &[Setting], now: i64) {
            step();
            let entry = &mut self.entries[position];
            entry.take_settings_from(in_the_file, settings);
            entry.updated_at = now;
        }

        /// Adds `entry` after the others.
        pub(super) fn add(&mut self, entry: Entry) {
            step();
            self.entries.push(entry);
        }

        pub(super) fn into_entries(self) -> Vec<Entry> {
            self.entries
        }
    }

    /// The ids given to entries that come in while their own id is live
    /// in the vault, or is another entry's in the file ([`Copies`]): each
    /// one an id that **nothing uses** — no live entry and no tombstone of
    /// the vault, no entry of the file that was handed to the merge
    /// (whatever the import does with it, and however many of them have
    /// it), and no entry given
    /// one before. (Entries the caller left out beforehand — `FORMAT.md`
    /// §6 rules 6 and 7 — and the file's tombstones are not seen here: a
    /// new id can be one of theirs. Neither is in the vault.)
    ///
    /// They are counted up from one place: the first is the first number
    /// after the id of the first entry that needs one that nothing uses,
    /// and each later one is the first after the last one given — an id
    /// being read as a number of 128 bits. Nothing depends on which ids
    /// these are; what the counting is for is the cost. Looked for afresh
    /// from each entry's own id — as an on-device file with a repeated id
    /// is settled (`FORMAT.md` §3b) — a file whose ids sit side by side in
    /// their thousands would make every search walk past all of them.
    /// Counting on, no id in use is passed twice: all the searches of one
    /// import together take at most as many steps as there are ids in use,
    /// and one more for each id given.
    pub(super) struct NewIds {
        in_use: HashSet<Uuid>,
        next: u128,
    }

    impl NewIds {
        /// Starts counting after `first`, the id of the first entry that
        /// needs a new one. One step for each id in use.
        pub(super) fn after(first: Uuid, live: &[Entry], deleted: &[Tombstone], in_the_file: &[Entry]) -> Self {
            let ids = live.iter().map(|e| e.id).chain(deleted.iter().map(|t| t.id)).chain(in_the_file.iter().map(|e| e.id));
            let mut in_use = HashSet::with_capacity(live.len() + deleted.len() + in_the_file.len());
            for id in ids {
                step();
                in_use.insert(id);
            }
            NewIds { in_use, next: first.as_u128().wrapping_add(1) }
        }

        /// An id nothing uses — in use from now on.
        pub(super) fn give(&mut self) -> Uuid {
            loop {
                step();
                let id = Uuid::from_u128(self.next);
                self.next = self.next.wrapping_add(1);
                if self.in_use.insert(id) {
                    return id;
                }
            }
        }
    }

    /// One lookup or one change. Counted in test builds, so that a test can
    /// say how much work an import did without timing it.
    #[inline(always)]
    fn step() {
        #[cfg(test)]
        super::tests::note_merge_step();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::strategy::Strategy;
    use std::collections::BTreeSet;

    fn entry(id: Uuid, issuer: &str, account: &str, secret: &str, updated_at: i64) -> Entry {
        Entry {
            id,
            entry_type: EntryType::Totp,
            issuer: Some(issuer.to_string()),
            account: account.to_string(),
            secret: secret.into(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: Some(30),
            counter: None,
            note: None,
            favorite: false,
            sort: 0,
            created_at: 1_000,
            updated_at,
            ext: BTreeMap::new(),
        }
    }

    // The older tests below are about entries alone. These four keep them
    // short: a vault that holds `entries` and nothing else, sealed and
    // opened through the real functions.

    fn seal_entries(vault_id: Uuid, entries: &[Entry], key: &crypto::VaultKey) -> Result<Vec<u8>, VaultError> {
        seal_vault(&VaultContents::with_entries(vault_id, entries.to_vec()), key)
    }

    fn open_entries(bytes: &[u8], key: &crypto::VaultKey) -> Result<Vec<Entry>, VaultError> {
        open_vault(bytes, key).map(|contents| contents.entries)
    }

    fn export_entries(vault_id: Uuid, entries: &[Entry], passphrase: &str) -> Result<Vec<u8>, VaultError> {
        seal_vault_for_export(&VaultContents::with_entries(vault_id, entries.to_vec()), passphrase)
    }

    fn import_entries(bytes: &[u8], passphrase: &str) -> Result<Vec<Entry>, VaultError> {
        open_vault_with_passphrase(bytes, passphrase).map(|contents| contents.entries)
    }

    // And three for looking at a file from outside this crate's own reading
    // of it: writing one this version would never write, and reading back
    // what was really written.

    /// A vault file with exactly `payload` — any bytes at all — as its
    /// payload, `slots` as its slots and `file_fields` as extra top-level
    /// keys: what a later version, an earlier one, or anyone else who knows
    /// the key could have written.
    fn seal_raw_bytes(
        payload: &[u8],
        key: &crypto::VaultKey,
        slots: Vec<Slot>,
        file_fields: &[(&str, JsonValue)],
    ) -> Vec<u8> {
        let vault_id = Uuid::new_v4();
        let nonce = crypto::random_nonce();
        let aad = header_aad(FORMAT_NAME, CURRENT_VERSION, vault_id, &slots, CIPHER_NAME);
        let ciphertext = crypto::seal(key.as_bytes(), &nonce, &aad, payload).unwrap();
        let mut file = serde_json::json!({
            "format": FORMAT_NAME,
            "version": CURRENT_VERSION,
            "vault_id": vault_id,
            "slots": slots,
            "cipher": CIPHER_NAME,
            "nonce": BASE64.encode(nonce),
            "payload": BASE64.encode(ciphertext),
        });
        for (name, value) in file_fields {
            file[*name] = value.clone();
        }
        serde_json::to_vec(&file).unwrap()
    }

    fn seal_raw(payload: &JsonValue, key: &crypto::VaultKey) -> Vec<u8> {
        seal_raw_bytes(&serde_json::to_vec(payload).unwrap(), key, Vec::new(), &[])
    }

    /// The decrypted payload document of `bytes`, as the JSON that is
    /// really in the file.
    fn payload_json(bytes: &[u8], key: &crypto::VaultKey) -> JsonValue {
        let file: VaultFile = serde_json::from_slice(bytes).unwrap();
        let nonce: [u8; crypto::NONCE_LEN] = BASE64.decode(&file.nonce).unwrap().try_into().unwrap();
        let aad = header_aad(&file.format, file.version, file.vault_id, &file.slots, &file.cipher);
        let plaintext =
            crypto::open(key.as_bytes(), &nonce, &aad, &BASE64.decode(&file.payload).unwrap()).unwrap();
        serde_json::from_slice(plaintext.expose()).unwrap()
    }

    fn live_json(id: Uuid, account: &str, secret: &str) -> JsonValue {
        serde_json::json!({
            "id": id, "type": "totp", "issuer": "Example", "account": account, "secret": secret,
            "algorithm": "SHA1", "digits": 6, "period": 30, "favorite": false, "sort": 0,
            "created_at": 1_000, "updated_at": 2_000
        })
    }

    fn payload_of(entries: Vec<JsonValue>) -> JsonValue {
        serde_json::json!({ "schema": 1, "entries": entries })
    }

    fn malformed_payload() -> Result<VaultContents, VaultError> {
        Err(VaultError::Malformed(PAYLOAD_MALFORMED.to_string()))
    }

    // ---- Secrets in memory ----------------------------------------------
    //
    // What is pinned here, and how:
    //
    //   - *by type*: an entry's secret, the decrypted payload and the
    //     serialized payload are `crypto::Secret`s, whose overwrite-on-drop
    //     is tested once, in `crypto`. A field changed back to a plain
    //     `String` does not compile here.
    //   - *by a probe*: parsed JSON that is thrown away is wiped string by
    //     string through `wipe_text`, which in test builds records what it
    //     was asked to wipe — so these tests can say *which* strings were
    //     wiped by an `open_vault`, not only that some function exists.
    //   - *by the buffer's size*: a buffer that was reserved once at its
    //     final length has no room to spare; one that grew does.
    //
    // What none of it shows: that no other copy existed (inside
    // `serde_json`, in a register, on the stack), or what freed memory
    // holds afterwards.

    thread_local! {
        /// Every string `wipe_text` has been asked to wipe on this thread,
        /// as it was just before it was wiped.
        static WIPED_TEXT: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    pub(super) fn note_text_wiped(text: &str) {
        WIPED_TEXT.with(|wiped| wiped.borrow_mut().push(text.to_string()));
    }

    /// What has been wiped on this thread since this was last called.
    fn wiped_since_last_asked() -> Vec<String> {
        let mut wiped = WIPED_TEXT.with(|wiped| std::mem::take(&mut *wiped.borrow_mut()));
        wiped.sort();
        wiped
    }

    #[test]
    fn an_entrys_secret_is_held_in_the_wiping_type_and_everything_that_carries_one_is_too() {
        fn wiped_on_drop<T: crypto::Zeroize>(_: &crypto::Secret<T>) {}

        let entry = fully_populated_entry();
        wiped_on_drop::<String>(&entry.secret);

        // The serialized payload, on its way to being sealed.
        let serialized: SecretBytes = serialize_secret(&payload_of(vec![live_json(Uuid::new_v4(), "a", "JBSWY3DP")])).unwrap();
        wiped_on_drop::<Vec<u8>>(&serialized);

        // The decrypted payload, on its way to being parsed.
        let key = crypto::VaultKey::generate();
        let nonce = crypto::random_nonce();
        let sealed = crypto::seal(key.as_bytes(), &nonce, b"", serialized.expose()).unwrap();
        let decrypted: SecretBytes = crypto::open(key.as_bytes(), &nonce, b"", &sealed).unwrap();
        wiped_on_drop::<Vec<u8>>(&decrypted);

        // A clone of an entry — what a merge, a save and an export all make
        // — is wiped the same way, because it is the same type.
        let copy: Entry = entry.clone();
        wiped_on_drop::<String>(&copy.secret);
    }

    #[test]
    fn neither_an_entry_nor_a_vault_prints_a_secret() {
        let entry = fully_populated_entry();
        let contents = VaultContents::with_entries(Uuid::new_v4(), vec![entry.clone()]);
        for printed in [format!("{entry:?}"), format!("{entry:#?}"), format!("{contents:?}")] {
            assert!(printed.contains("secret: Secret(..)"), "{printed}");
            assert!(!printed.contains(entry.secret.expose().as_str()), "{printed}");
            // Still a description of the entry — only the secret is withheld.
            assert!(printed.contains("alice@example.com"), "{printed}");
        }
    }

    #[test]
    fn the_secret_is_still_the_plain_json_string_the_format_says_it_is() {
        // The wrapper changes what happens in memory, not one byte of the
        // file (`FORMAT.md` §3: `secret` is a string).
        let entry = fully_populated_entry();
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["secret"], JsonValue::String("JBSWY3DPEHPK3PXP".to_string()));
        let back: Entry = serde_json::from_value(json).unwrap();
        assert_eq!(back, entry);
        assert_eq!(back.secret, "JBSWY3DPEHPK3PXP");

        // And anything but a string is still refused.
        let mut wrong = serde_json::to_value(&entry).unwrap();
        wrong["secret"] = serde_json::json!(["JBSWY3DPEHPK3PXP"]);
        assert!(serde_json::from_value::<Entry>(wrong).is_err());
    }

    #[test]
    fn the_payload_is_serialized_into_one_buffer_of_exactly_its_length() {
        // Sizes on both sides of every power of two a growing buffer would
        // have passed through.
        for count in [0usize, 1, 2, 3, 7, 40, 333, 1_500] {
            let entries: Vec<JsonValue> = (0..count)
                .map(|index| live_json(Uuid::new_v4(), &format!("account \"{index}\" \u{e9}"), "JBSWY3DPEHPK3PXP"))
                .collect();
            let payload = payload_of(entries);

            let serialized = serialize_secret(&payload).unwrap();
            assert_eq!(serialized.expose(), &serde_json::to_vec(&payload).unwrap(), "{count} entries: the same bytes");
            assert_eq!(
                serialized.expose().capacity(),
                serialized.expose().len(),
                "{count} entries: no room to spare, so the buffer never grew"
            );
        }
    }

    #[test]
    fn every_string_in_a_json_tree_is_reached_values_and_keys_at_every_depth() {
        let mut tree = serde_json::json!({
            "secret": "JBSWY3DPEHPK3PXP",
            "nested": { "inner key": ["one", 2, null, { "deep key": "deep value" }], "flag": true },
            "list": [["a"], [], "b"],
            "number": 7.5,
            "empty": ""
        });

        let mut seen: Vec<String> = Vec::new();
        for_each_string_in(&mut tree, &mut |text| seen.push(text.clone()));
        seen.sort();

        let mut expected = vec![
            // keys
            "secret", "nested", "inner key", "deep key", "flag", "list", "number", "empty",
            // values
            "JBSWY3DPEHPK3PXP", "one", "deep value", "a", "b", "",
        ];
        expected.sort();
        assert_eq!(seen, expected);
        assert_eq!(tree, JsonValue::Null, "and nothing of the tree is left");
    }

    #[test]
    fn wiping_a_json_tree_wipes_every_string_in_it() {
        assert!(wiped_since_last_asked().is_empty());

        let mut tree = serde_json::json!({ "k": ["v", { "k2": "v2" }] });
        wipe_json(&mut tree);
        assert_eq!(wiped_since_last_asked(), ["k", "k2", "v", "v2"]);
        assert_eq!(tree, JsonValue::Null);

        // `SecretJson` does the same when it is dropped — at the end of a
        // scope, or on the way out of one.
        let held = SecretJson::new(serde_json::json!({ "accounts": [{ "secret": "JBSWY3DPEHPK3PXP" }] }));
        assert_eq!(held.expose()["accounts"][0]["secret"], "JBSWY3DPEHPK3PXP");
        assert_eq!(format!("{held:?}"), "SecretJson(..)");
        assert!(wiped_since_last_asked().is_empty(), "not before it is dropped");
        drop(held);
        assert_eq!(wiped_since_last_asked(), ["JBSWY3DPEHPK3PXP", "accounts", "secret"]);
    }

    #[test]
    fn opening_a_vault_wipes_the_fields_of_every_element_it_read() {
        let key = crypto::VaultKey::generate();
        let live_id = Uuid::new_v4();
        let deleted_id = Uuid::new_v4();

        // One live entry, and one deleted entry in the shape files had
        // before 2026-12-11: the whole entry, secret included, with
        // `deleted_at` set.
        let mut deleted = live_json(deleted_id, "deleted@example.com", "DELETEDSECRETAAAA");
        deleted["deleted_at"] = serde_json::json!(5_000);
        deleted["note"] = serde_json::json!("a note on the deleted entry");
        let bytes = seal_raw(&payload_of(vec![live_json(live_id, "alice", "LIVESECRETAAAAAA"), deleted]), &key);

        assert!(wiped_since_last_asked().is_empty());
        let contents = open_vault(&bytes, &key).unwrap();
        let wiped = wiped_since_last_asked();

        // The deleted entry's secret was read from the file, used for
        // nothing, and wiped. So was every other string of that element.
        for gone in ["DELETEDSECRETAAAA", "deleted@example.com", "a note on the deleted entry"] {
            assert_eq!(wiped.iter().filter(|text| *text == gone).count(), 1, "{gone}: {wiped:?}");
        }
        assert_eq!(contents.tombstones, vec![Tombstone { id: deleted_id, deleted_at: 5_000 }]);

        // The live entry's fields as they were read are wiped too; the
        // entry holds its own copy of the secret, in the wiping type.
        assert_eq!(wiped.iter().filter(|text| *text == "LIVESECRETAAAAAA").count(), 1, "{wiped:?}");
        assert_eq!(contents.entries.len(), 1);
        assert_eq!(contents.entries[0].secret, "LIVESECRETAAAAAA");
        assert_eq!(contents.entries[0].account, "alice");

        // Every field name of both elements went the same way: 12 names on
        // the live one, 14 on the deleted one.
        assert_eq!(wiped.iter().filter(|text| *text == "secret").count(), 2);
        assert_eq!(wiped.iter().filter(|text| *text == "deleted_at").count(), 1);

        // A payload that fails to parse part-way through an element leaves
        // nothing of that element behind either: here the secret is read
        // and then the entry turns out to have no `account`.
        let mut broken = live_json(Uuid::new_v4(), "x", "BROKENSECRETAAAA");
        broken.as_object_mut().unwrap().remove("account");
        let bytes = seal_raw(&payload_of(vec![broken]), &key);
        assert_eq!(open_vault(&bytes, &key), malformed_payload());
        assert!(wiped_since_last_asked().contains(&"BROKENSECRETAAAA".to_string()));
    }

    // ---- Entry (de)serialization ---------------------------------------

    #[test]
    fn entry_round_trips_through_json() {
        let e = entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100);
        let json = serde_json::to_vec(&e).unwrap();
        let back: Entry = serde_json::from_slice(&json).unwrap();
        assert_eq!(e, back);
    }

    #[test]
    fn entry_defaults_digits_and_algorithm_when_absent() {
        let json = serde_json::json!({
            "id": Uuid::new_v4(),
            "type": "totp",
            "account": "alice@example.com",
            "secret": "JBSWY3DPEHPK3PXP",
            "created_at": 1,
            "updated_at": 1
        });
        let e: Entry = serde_json::from_value(json).unwrap();
        assert_eq!(e.digits, 6);
        assert_eq!(e.algorithm, Algorithm::Sha1);
        assert_eq!(e.issuer, None);
        assert!(!e.favorite);
        assert_eq!(e.sort, 0);
    }

    #[test]
    fn entry_preserves_unknown_fields_on_round_trip() {
        let json = serde_json::json!({
            "id": Uuid::new_v4(),
            "type": "totp",
            "account": "alice@example.com",
            "secret": "JBSWY3DPEHPK3PXP",
            "created_at": 1,
            "updated_at": 1,
            "from_the_future": {"nested": true, "n": 7},
            "another_unknown": "value"
        });
        let e: Entry = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(
            e.ext.get("from_the_future"),
            Some(&serde_json::json!({"nested": true, "n": 7}))
        );
        assert_eq!(e.ext.get("another_unknown"), Some(&serde_json::json!("value")));

        // Re-serializing adds this version's own defaulted fields
        // (algorithm, digits, favorite, sort) that weren't present in the
        // minimal input — that's expected, not data loss. What I9 actually
        // requires is a *fixed point*: once those defaults are written
        // once, a second round trip must change nothing further, and the
        // unknown fields must still be there, untouched, after it.
        let once = serde_json::to_value(&e).unwrap();
        let e2: Entry = serde_json::from_value(once.clone()).unwrap();
        let twice = serde_json::to_value(&e2).unwrap();
        assert_eq!(once, twice);
        assert_eq!(twice["from_the_future"], json["from_the_future"]);
        assert_eq!(twice["another_unknown"], json["another_unknown"]);
    }

    // ---- Reserved entry field names: an `ext` key must never shadow one
    // of the entry's own fields ---------------------------------------------

    /// Every field set — every optional one `Some` — and an empty `ext`, so
    /// the JSON object this serializes to has exactly the keys `Entry`
    /// itself owns. **When adding a field to `Entry`, set it to a present
    /// value here** (never `None`, which `skip_serializing_if` would hide
    /// from the test below).
    fn fully_populated_entry() -> Entry {
        Entry {
            id: Uuid::new_v4(),
            entry_type: EntryType::Hotp,
            issuer: Some("Example".to_string()),
            account: "alice@example.com".to_string(),
            secret: "JBSWY3DPEHPK3PXP".into(),
            algorithm: Algorithm::Sha256,
            digits: 8,
            period: Some(30),
            counter: Some(7),
            note: Some("a note".to_string()),
            favorite: true,
            sort: 3,
            created_at: 1_000,
            updated_at: 2_000,
            ext: BTreeMap::new(),
        }
    }

    fn keys_of(value: &JsonValue) -> BTreeSet<String> {
        value.as_object().expect("a JSON object").keys().cloned().collect()
    }

    fn names(list: &[&str]) -> BTreeSet<String> {
        let set: BTreeSet<String> = list.iter().map(|name| name.to_string()).collect();
        assert_eq!(set.len(), list.len(), "a reserved-name list names something twice");
        set
    }

    #[test]
    fn reserved_entry_fields_are_exactly_the_keys_an_entries_element_can_carry() {
        // An element of `entries` is a live entry or a tombstone; between
        // them these are all the keys this version gives a meaning to.
        let mut serialized = keys_of(&serde_json::to_value(fully_populated_entry()).unwrap());
        serialized.extend(keys_of(&serde_json::to_value(Tombstone { id: Uuid::new_v4(), deleted_at: 3_000 }).unwrap()));

        assert_eq!(
            serialized,
            names(RESERVED_ENTRY_FIELDS),
            "RESERVED_ENTRY_FIELDS must list exactly the JSON keys `Entry` and `Tombstone` serialize — a \
             field was added to (or removed from) one of them without updating the list, which would let \
             an `ext` key shadow it and make a sealed vault unopenable"
        );
    }

    #[test]
    fn the_other_reserved_name_lists_are_exactly_what_this_version_writes_at_each_level() {
        // The file: a vault with nothing carried has exactly the seven keys.
        let key = crypto::VaultKey::generate();
        let sealed = seal_vault(&VaultContents::new(Uuid::new_v4()), &key).unwrap();
        assert_eq!(keys_of(&serde_json::from_slice(&sealed).unwrap()), names(RESERVED_FILE_FIELDS));

        // The payload document: exactly the two.
        assert_eq!(keys_of(&payload_json(&sealed, &key)), names(RESERVED_PAYLOAD_FIELDS));

        // A slot: `type`, and then whatever its fields are.
        let slot = Slot { slot_type: "passphrase".to_string(), fields: BTreeMap::new() };
        assert_eq!(keys_of(&serde_json::to_value(slot).unwrap()), names(RESERVED_SLOT_FIELDS));
    }

    /// An entry whose `ext` holds every reserved name (with a value of the
    /// wrong type for most of them) plus two genuinely unknown keys.
    fn entry_with_colliding_ext() -> Entry {
        let mut e = entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100);
        for name in RESERVED_ENTRY_FIELDS {
            e.ext.insert(name.to_string(), serde_json::json!("x"));
        }
        e.ext
            .insert("from_the_future".to_string(), serde_json::json!({"nested": true, "n": 7}));
        e.ext.insert("another_unknown".to_string(), serde_json::json!("value"));
        e
    }

    /// What `entry_with_colliding_ext()` must read back as: every real
    /// field as it was, the reserved names gone from `ext`, the two
    /// unknown keys still there.
    fn without_the_reserved_keys(mut e: Entry) -> Entry {
        e.ext.retain(|key, _| !RESERVED_ENTRY_FIELDS.contains(&key.as_str()));
        assert_eq!(e.ext.len(), 2, "only the two genuinely unknown keys are left");
        e
    }

    #[test]
    fn seal_drops_ext_keys_that_collide_with_entry_fields_and_keeps_unknown_ones() {
        let colliding = entry_with_colliding_ext();
        let untouched = entry(Uuid::new_v4(), "Другой", "bob@example.com", "KRSXG5CTMVRXEZLU", 200);

        // The hazard is real, not hypothetical: written as it stands, this
        // entry is a JSON object with duplicated keys that never reads back.
        let as_is = serde_json::to_vec(&colliding).unwrap();
        assert!(
            serde_json::from_slice::<Entry>(&as_is).is_err(),
            "precondition: an entry serialized with colliding `ext` keys must be unreadable, \
             otherwise this test proves nothing"
        );

        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[colliding.clone(), untouched.clone()], &vault_key).unwrap();
        let opened = open_entries(&sealed, &vault_key).expect("a vault this crate sealed must always open again");

        assert_eq!(opened, vec![without_the_reserved_keys(colliding), untouched]);
    }

    #[test]
    fn seal_never_lets_an_ext_key_fill_in_an_absent_field_or_delete_the_entry() {
        // The quiet variant of the same bug: `entry()` leaves `note` and
        // `counter` as `None`, so they are skipped on serialization — and
        // correctly typed `ext` values under those names would be read back
        // *as* those fields, with no error at all. Worst of all is
        // `deleted_at`, which is not a field of a live entry at all: an
        // element of `entries` that carries one is a tombstone.
        let mut e = entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100);
        e.ext.insert("deleted_at".to_string(), serde_json::json!(1));
        e.ext.insert("note".to_string(), serde_json::json!("injected"));
        e.ext.insert("counter".to_string(), serde_json::json!(99));

        let as_is: EntryRecord = serde_json::from_slice(&serde_json::to_vec(&e).unwrap()).unwrap();
        assert!(
            matches!(as_is, EntryRecord::Tombstone(Tombstone { deleted_at: 1, .. })),
            "precondition: serialized as it stands, the `ext` key would turn a live entry into a tombstone \
             and throw the rest of it away"
        );

        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), std::slice::from_ref(&e), &vault_key).unwrap();
        let opened = open_vault(&sealed, &vault_key).unwrap();

        assert!(opened.tombstones.is_empty(), "the entry must still be live");
        assert_eq!(opened.entries.len(), 1);
        assert_eq!(opened.entries[0].note, None);
        assert_eq!(opened.entries[0].counter, None);
        assert!(opened.entries[0].ext.is_empty());
        assert_eq!(opened.entries[0].id, e.id);
        assert_eq!(opened.entries[0].secret, e.secret);
    }

    #[test]
    fn export_seal_drops_colliding_ext_keys_too() {
        // `seal_vault_for_export` shares the seal path with `seal_vault`;
        // this pins that an export can't be made unopenable either.
        let colliding = entry_with_colliding_ext();
        let sealed =
            export_entries(Uuid::new_v4(), std::slice::from_ref(&colliding), "correct horse battery staple")
                .unwrap();
        let opened = import_entries(&sealed, "correct horse battery staple")
            .expect("an export this crate sealed must always open again");

        assert_eq!(opened, vec![without_the_reserved_keys(colliding)]);
    }

    // ---- Vault round trip (S2 exit criterion) ---------------------------

    #[test]
    fn vault_round_trip_at_rest() {
        let vault_id = Uuid::new_v4();
        let vault_key = crypto::VaultKey::generate();
        let entries = vec![
            entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100),
            entry(Uuid::new_v4(), "Другой", "bob@example.com", "KRSXG5CTMVRXEZLU", 200),
        ];

        let sealed = seal_entries(vault_id, &entries, &vault_key).unwrap();
        let opened = open_entries(&sealed, &vault_key).unwrap();

        assert_eq!(opened, entries);
    }

    #[test]
    fn vault_round_trip_at_rest_has_empty_slots() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &vault_key).unwrap();
        let file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        assert!(file.slots.is_empty());
        assert_eq!(file.format, FORMAT_NAME);
        assert_eq!(file.version, CURRENT_VERSION);
        assert_eq!(file.cipher, CIPHER_NAME);
    }

    #[test]
    fn vault_round_trip_for_export_with_passphrase() {
        let vault_id = Uuid::new_v4();
        let entries = vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100)];

        let sealed = export_entries(vault_id, &entries, "correct horse battery staple").unwrap();

        let file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        assert_eq!(file.slots.len(), 1);
        assert_eq!(file.slots[0].slot_type, "passphrase");

        let opened = import_entries(&sealed, "correct horse battery staple").unwrap();
        assert_eq!(opened, entries);
    }

    // ---- Golden export fixture (I9 / S5's first real export file) -----
    //
    // `tests/fixtures/s5_export_sample.ferrumvault` was generated once by a
    // throwaway program calling `seal_vault_for_export` with the two
    // entries and passphrase reproduced below, then committed to the repo.
    // This is the first fixture in this crate's "a file written by any
    // released version must still open in every later version" story
    // (FORMAT.md §7) — later sprints are expected to add one golden file
    // per released version and keep asserting all of them still open.
    #[test]
    fn s5_export_fixture_still_opens_with_its_documented_passphrase() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/s5_export_sample.ferrumvault");
        let bytes = std::fs::read(path).expect("fixture file must exist and be readable");

        let entries = import_entries(&bytes, "s5-fixture-passphrase-do-not-reuse")
            .expect("the golden S5 export fixture must still open with its documented passphrase");

        assert_eq!(entries.len(), 2);

        let alice = entries
            .iter()
            .find(|e| e.account == "alice@example.com")
            .expect("alice entry must survive");
        assert_eq!(alice.id, Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap());
        assert_eq!(alice.entry_type, EntryType::Totp);
        assert_eq!(alice.issuer, Some("Example".to_string()));
        assert_eq!(alice.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(alice.algorithm, Algorithm::Sha1);
        assert_eq!(alice.digits, 6);
        assert_eq!(alice.period, Some(30));

        let bob = entries
            .iter()
            .find(|e| e.account == "bob@example.com")
            .expect("bob entry must survive");
        assert_eq!(bob.id, Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap());
        assert_eq!(bob.entry_type, EntryType::Hotp);
        assert_eq!(bob.algorithm, Algorithm::Sha256);
        assert_eq!(bob.digits, 8);
        assert_eq!(bob.counter, Some(5));
        assert!(bob.favorite);

        // Wrong passphrase against the same real-world fixture file must
        // still fail cleanly, not just in a freshly-sealed-in-memory test.
        assert_eq!(
            import_entries(&bytes, "wrong passphrase"),
            Err(VaultError::WrongPassphrase)
        );
    }

    #[test]
    fn export_wrong_passphrase_fails_cleanly() {
        let sealed = export_entries(Uuid::new_v4(), &[], "right passphrase").unwrap();
        let result = import_entries(&sealed, "wrong passphrase");
        assert_eq!(result, Err(VaultError::WrongPassphrase));
    }

    // ---- An export is sealed under its own key (FORMAT.md §5/§10,
    // decision of 2026-12-11) ---------------------------------------------

    /// Recovers the key an export's payload is encrypted under, the same
    /// way `open_vault_with_passphrase` does internally — tests only.
    fn export_payload_key(sealed: &[u8], passphrase: &str) -> crypto::VaultKey {
        let file: VaultFile = serde_json::from_slice(sealed).unwrap();
        let slot = file
            .slots
            .iter()
            .find_map(Slot::as_passphrase)
            .expect("an export carries a passphrase slot");
        crypto::unwrap_key_from_passphrase(&slot, passphrase).expect("the right passphrase unwraps the slot")
    }

    fn wrapped_key_text(sealed: &[u8]) -> String {
        let file: VaultFile = serde_json::from_slice(sealed).unwrap();
        assert_eq!(file.slots.len(), 1, "an export carries exactly one slot");
        file.slots[0].fields["wrapped_key"]
            .as_str()
            .expect("wrapped_key is base64 text")
            .to_string()
    }

    #[test]
    fn every_export_is_sealed_under_its_own_fresh_key() {
        let vault_id = Uuid::new_v4();
        let entries = vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100)];
        let passphrase = "correct horse battery staple";

        // Same vault, same entries, same passphrase — everything a caller
        // controls is identical, so any difference comes from the writer.
        let first = export_entries(vault_id, &entries, passphrase).unwrap();
        let second = export_entries(vault_id, &entries, passphrase).unwrap();

        assert_ne!(
            wrapped_key_text(&first),
            wrapped_key_text(&second),
            "two exports must not carry the same wrapped key"
        );

        // A different wrapped key is not proof by itself (a fresh salt and
        // nonce would change it even if the same key were wrapped twice):
        // unwrap both and compare the payload keys themselves.
        let first_key = export_payload_key(&first, passphrase);
        let second_key = export_payload_key(&second, passphrase);
        assert!(
            first_key != second_key,
            "two exports of the same vault must not share a payload key"
        );

        // And each key opens only its own export: recovering one export's
        // key (say, by cracking its passphrase) gives nothing on the other.
        assert_eq!(open_entries(&first, &first_key).unwrap(), entries);
        assert_eq!(open_entries(&second, &second_key).unwrap(), entries);
        assert_eq!(open_entries(&first, &second_key), Err(VaultError::Tampered));
        assert_eq!(open_entries(&second, &first_key), Err(VaultError::Tampered));
    }

    #[test]
    fn at_rest_file_opened_with_wrong_key_fails_cleanly() {
        let vault_key = crypto::VaultKey::generate();
        let wrong_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &vault_key).unwrap();
        let result = open_entries(&sealed, &wrong_key);
        assert_eq!(result, Err(VaultError::Tampered));
    }

    #[test]
    fn at_rest_file_has_no_passphrase_slot_to_open_with_a_passphrase() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &vault_key).unwrap();
        let result = import_entries(&sealed, "anything");
        assert_eq!(result, Err(VaultError::NoPassphraseSlot));
    }

    // ---- Tamper tests at the vault-file level ---------------------------

    #[test]
    fn tampered_payload_byte_fails_to_open() {
        let vault_key = crypto::VaultKey::generate();
        let entries = vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 1)];
        let sealed = seal_entries(Uuid::new_v4(), &entries, &vault_key).unwrap();

        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        // Flip a byte in the middle of the base64 payload text.
        let mut payload_bytes = file.payload.into_bytes();
        let mid = payload_bytes.len() / 2;
        payload_bytes[mid] = if payload_bytes[mid] == b'A' { b'B' } else { b'A' };
        file.payload = String::from_utf8(payload_bytes).unwrap();

        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(open_entries(&tampered, &vault_key), Err(VaultError::Tampered));
    }

    #[test]
    fn tampered_nonce_fails_to_open() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &vault_key).unwrap();

        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        let mut nonce_bytes = file.nonce.into_bytes();
        let mid = nonce_bytes.len() / 2;
        nonce_bytes[mid] = if nonce_bytes[mid] == b'A' { b'B' } else { b'A' };
        file.nonce = String::from_utf8(nonce_bytes).unwrap();

        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(open_entries(&tampered, &vault_key), Err(VaultError::Tampered));
    }

    #[test]
    fn tampered_header_field_fails_to_open() {
        // Swapping an authenticated header field (here: `vault_id`) must
        // be caught even though `vault_id` has nothing to do with the
        // cipher itself — this is exactly what authenticating the header
        // alongside the payload is for (`FORMAT.md`).
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &vault_key).unwrap();

        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        file.vault_id = Uuid::new_v4();

        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(open_entries(&tampered, &vault_key), Err(VaultError::Tampered));
    }

    #[test]
    fn corrupted_header_json_fails_cleanly_not_a_panic() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &vault_key).unwrap();
        let mut corrupted = sealed.clone();
        // Truncate the file mid-header — this must be a clean error, never
        // a panic, since a corrupted file is exactly what this test
        // simulates (accidental truncation, a bad transfer, disk damage).
        corrupted.truncate(10);
        let result = open_entries(&corrupted, &vault_key);
        assert!(matches!(result, Err(VaultError::Malformed(_))));
    }

    #[test]
    fn garbage_bytes_fail_cleanly_not_a_panic() {
        let vault_key = crypto::VaultKey::generate();
        let result = open_entries(b"not json at all", &vault_key);
        assert!(matches!(result, Err(VaultError::Malformed(_))));
    }

    #[test]
    fn unknown_version_is_rejected() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &vault_key).unwrap();
        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        file.version = 999;
        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(open_entries(&tampered, &vault_key), Err(VaultError::UnsupportedVersion(999)));
    }

    #[test]
    fn unsupported_format_name_is_rejected() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &vault_key).unwrap();
        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        file.format = "some-other-vault-format".to_string();
        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(open_entries(&tampered, &vault_key), Err(VaultError::UnsupportedFormat));
    }

    // ---- An error says nothing of what the file contained ----------------

    #[test]
    fn no_error_repeats_anything_from_a_file_that_is_not_a_vault() {
        // The file is whatever the user picked. A seed in it — in the place
        // of a field, as a field's value, as the whole file — must not come
        // back in the error, as a message or as `{:?}`.
        const SEED: &str = "JBSWY3DPEHPK3PXP";
        const NUMERIC_SEED: u64 = 2_345_672_345_672_345;

        let key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &key).unwrap();
        let good: JsonValue = serde_json::from_slice(&sealed).unwrap();
        let with = |field: &str, value: JsonValue| {
            let mut file = good.clone();
            file[field] = value;
            serde_json::to_vec(&file).unwrap()
        };
        type IsExpected = Box<dyn Fn(&VaultError) -> bool>;
        let not_a_vault_file = |why: &str| -> IsExpected {
            let prefix = format!("not a vault file: {why} (line 1, column ");
            Box::new(move |error| matches!(error, VaultError::Malformed(text) if text.starts_with(&prefix)))
        };
        let exactly = |expected: VaultError| -> IsExpected { Box::new(move |error| *error == expected) };
        let wrong_structure = "its JSON does not have the expected structure";

        let cases: Vec<(&str, Vec<u8>, IsExpected)> = vec![
            // Not JSON at all: a secret saved as a text file.
            ("the file is a bare seed", SEED.as_bytes().to_vec(), not_a_vault_file("it is not valid JSON")),
            (
                "the file stops half-way",
                format!("{{\"format\":\"{SEED}").into_bytes(),
                not_a_vault_file("it ends before its JSON does"),
            ),
            // JSON of the wrong shape. `serde_json` describes each of these
            // by quoting the value it found.
            ("the file is a JSON string", format!("\"{SEED}\"").into_bytes(), not_a_vault_file(wrong_structure)),
            ("format is a list", with("format", serde_json::json!([SEED])), not_a_vault_file(wrong_structure)),
            ("version is text", with("version", serde_json::json!(SEED)), not_a_vault_file(wrong_structure)),
            (
                "version is too large for its type",
                with("version", serde_json::json!(NUMERIC_SEED)),
                not_a_vault_file(wrong_structure),
            ),
            ("vault_id is not an id", with("vault_id", serde_json::json!(SEED)), not_a_vault_file(wrong_structure)),
            ("slots is text", with("slots", serde_json::json!(SEED)), not_a_vault_file(wrong_structure)),
            // The right shape, with a seed where a known value should be.
            ("format is a seed", with("format", serde_json::json!(SEED)), exactly(VaultError::UnsupportedFormat)),
            ("cipher is a seed", with("cipher", serde_json::json!(SEED)), exactly(VaultError::UnsupportedCipher)),
            (
                "version is a number made of a seed's digits",
                with("version", serde_json::json!(234_567_234)),
                exactly(VaultError::UnsupportedVersion(100_000)),
            ),
            (
                "nonce is a seed and a stray character",
                with("nonce", serde_json::json!(format!("{SEED}!"))),
                exactly(VaultError::Malformed("nonce is not valid base64".to_string())),
            ),
            (
                "payload is a seed and a stray character",
                with("payload", serde_json::json!(format!("{SEED}*"))),
                exactly(VaultError::Malformed("payload is not valid base64".to_string())),
            ),
        ];

        for (what, file, is_the_expected_error) in &cases {
            let opened_with_the_key = open_vault(file, &key).expect_err(what);
            let opened_as_an_export = open_vault_with_passphrase(file, "a passphrase").expect_err(what);

            assert!(is_the_expected_error(&opened_with_the_key), "{what}: {opened_with_the_key:?}");
            for error in [opened_with_the_key, opened_as_an_export] {
                let shown = format!("{error} | {error:?}");
                assert!(!shown.contains(SEED), "{what}: {shown}");
                assert!(!shown.contains(&SEED[..8]) && !shown.contains(&SEED[8..]), "{what}: {shown}");
                assert!(!shown.contains("2345672"), "{what}: {shown}");
            }
        }

        // A version that could have been meant is still said back.
        let version_two = with("version", serde_json::json!(2));
        let error = open_vault(&version_two, &key).unwrap_err();
        assert_eq!(error, VaultError::UnsupportedVersion(2));
        assert_eq!(error.to_string(), "unsupported vault version 2 (this build only reads version 1)");
        assert_eq!(
            VaultError::UnsupportedVersion(100_000).to_string(),
            "unsupported vault version 100000 or more (this build only reads version 1)"
        );
    }

    #[test]
    fn a_json_fault_gives_the_kind_and_the_place_and_none_of_the_text() {
        let fault = |text: &str| json_fault(&serde_json::from_str::<Vec<u32>>(text).unwrap_err());

        assert_eq!(fault("[1, 2"), "it ends before its JSON does (line 1, column 5)");
        assert_eq!(fault("[1, }"), "it is not valid JSON (line 1, column 5)");
        assert_eq!(
            fault("[1,\n \"JBSWY3DPEHPK3PXP\"]"),
            "its JSON does not have the expected structure (line 2, column 19)"
        );
        // What the parser itself says of that last one — which is why its
        // message is not passed on.
        let parsers_own = serde_json::from_str::<Vec<u32>>("[1,\n \"JBSWY3DPEHPK3PXP\"]").unwrap_err().to_string();
        assert!(parsers_own.contains("JBSWY3DPEHPK3PXP"), "{parsers_own}");
    }

    #[test]
    fn vault_file_preserves_unknown_top_level_fields_on_round_trip() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_entries(Uuid::new_v4(), &[], &vault_key).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
        value["sync_hint"] = serde_json::json!("future-phase-3-field");

        let file: VaultFile = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            file.ext.get("sync_hint"),
            Some(&serde_json::json!("future-phase-3-field"))
        );
        let round_tripped = serde_json::to_value(&file).unwrap();
        assert_eq!(round_tripped, value);
    }

    // ---- Merge rules, each exercised independently (FORMAT.md §6) ---------

    /// The time of the import in these tests: later than every timestamp
    /// the entries carry unless a test says otherwise.
    const NOW: i64 = 10_000;

    fn vault_of(entries: Vec<Entry>) -> VaultContents {
        VaultContents::with_entries(Uuid::new_v4(), entries)
    }

    /// An import that is expected to ask nothing, carried out: prepared,
    /// found to have no question, and applied. What was forecast for it is
    /// what happened.
    fn import_asking_nothing(existing: &VaultContents, incoming: &[Entry], now: i64) -> (VaultContents, MergeReport) {
        let prepared = prepare_import(existing, incoming.to_vec());
        assert_eq!(prepared.conflicts(), [], "this import was not expected to ask anything");
        let (merged, report) = prepared.apply(existing, &[], now).expect("an import that asks nothing needs no choices");
        let forecast = prepared.forecast();
        assert_eq!(
            report,
            MergeReport { added: forecast.added, updated: 0, skipped: forecast.skipped },
            "with nothing to ask, what was forecast is what happened"
        );
        (merged, report)
    }

    /// An import that asks, answered with `choices` — one for each
    /// question, in the file's order.
    fn import_choosing(
        existing: &VaultContents,
        incoming: &[Entry],
        choices: &[ConflictChoice],
        now: i64,
    ) -> (VaultContents, MergeReport) {
        let prepared = prepare_import(existing, incoming.to_vec());
        assert_eq!(prepared.conflicts().len(), choices.len(), "one choice for each question");
        prepared.apply(existing, choices, now).expect("the right number of choices, for the vault it was prepared against")
    }

    // ---- Rule 1: an entry found by its id (owner, 2026-12-12) -------------
    //
    // Until then the copy changed later replaced the other, whole, and
    // nothing was asked. Now two copies of one entry are compared as two
    // entries of one account are, with the names added; nothing of the
    // vault's entry changes without an answer; `updated_at` decides
    // nothing; and an entry that has another secret under a live id is
    // another entry.

    /// The id an entry is given when its own is live in the vault and
    /// nothing else is in the way: the next number.
    fn the_id_after(id: Uuid) -> Uuid {
        Uuid::from_u128(id.as_u128().wrapping_add(1))
    }

    fn skipped(skipped: usize) -> MergeReport {
        MergeReport { added: 0, updated: 0, skipped }
    }

    #[test]
    fn merge_rule1_a_copy_that_differs_only_in_star_place_dates_or_unknown_fields_changes_nothing_and_asks_nothing() {
        let here = Entry { sort: 2, ..entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100) };
        let vault = vault_of(vec![here.clone()]);

        type Change = fn(&mut Entry);
        let changes: [(&str, Change); 8] = [
            ("the same in everything", |_| {}),
            ("starred", |e| e.favorite = true),
            ("moved in the list", |e| e.sort = 9),
            ("changed later", |e| e.updated_at = 900),
            ("changed earlier", |e| e.updated_at = 1),
            ("added at another time", |e| e.created_at = 5),
            ("carrying a field of a later version", |e| {
                e.ext.insert("later".to_string(), serde_json::json!({ "kept": [1, 2] }));
            }),
            ("all of those, and its period not written out", |e| {
                e.favorite = true;
                e.sort = 9;
                e.updated_at = 900;
                e.created_at = 5;
                e.period = None;
                e.ext.insert("later".to_string(), serde_json::json!(1));
            }),
        ];
        for (what, change) in changes {
            let mut in_the_file = here.clone();
            change(&mut in_the_file);
            assert_eq!(offered_by_the_file(&here, &in_the_file), [], "{what}");
            // Not replaced by the later copy, not re-stamped, not given
            // the file's star, place, dates or unknown fields: as it was.
            assert_eq!(import_asking_nothing(&vault, &[in_the_file], NOW), (vault.clone(), skipped(1)), "{what}");
        }
    }

    #[test]
    fn merge_rule1_two_copies_of_one_entry_are_asked_about_where_the_files_offers_something_and_each_answer_does_what_it_says() {
        use ConflictChoice::{KeepBoth, KeepExisting, UseIncoming};
        // The case reproduced in the review of 2026-12-12. Two phones hold
        // one HOTP entry under one id: B was set up from A's backup. On A
        // the account is then used 35 times — its counter goes from 5 to 40
        // — and given a note; A last changed it at 100. On B, where the
        // counter is still 5, it is starred, later, at 200.
        let id = Uuid::new_v4();
        let on_a = {
            let mut e = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 100);
            as_hotp(&mut e, Some(40));
            e.note = Some("recovery codes: 1234 5678".to_string());
            e
        };
        let on_b = {
            let mut e = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 200);
            as_hotp(&mut e, Some(5));
            e.favorite = true;
            e.sort = 3;
            e
        };
        let (phone_a, phone_b) = (vault_of(vec![on_a.clone()]), vault_of(vec![on_b.clone()]));

        // B's backup, imported into A. B's copy is the one changed later —
        // which decides nothing. It offers nothing A's has not got: its
        // counter is behind, it has no note, and a star is not something
        // an import brings to an entry the vault has. Nothing is asked and
        // nothing changes. (Until 2026-12-12: "1 updated" — A's entry
        // replaced whole, its counter back at 5 and its note gone.)
        assert_eq!(offered_by_the_file(&on_a, &on_b), []);
        assert_eq!(import_asking_nothing(&phone_a, std::slice::from_ref(&on_b), NOW), (phone_a.clone(), skipped(1)));

        // A's backup, imported into B. A's copy is the older one — which
        // decides nothing either. It offers a counter that is ahead and a
        // note: that is asked. (Until 2026-12-12: skipped, as the older.)
        let prepared = prepare_import(&phone_b, vec![on_a.clone()]);
        assert_eq!(prepared.forecast(), ImportForecast::default());
        let [question] = prepared.conflicts() else { panic!("one question: {:?}", prepared.conflicts()) };
        assert_eq!((question.existing_id, &question.differs), (id, &vec![Setting::Counter, Setting::Note]));
        assert_eq!((question.existing.counter, question.incoming.counter), (Some(5), Some(40)));

        // Keep the vault's: nothing changes.
        let (kept, report) = prepared.apply(&phone_b, &[KeepExisting], NOW).unwrap();
        assert_eq!((&kept, report), (&phone_b, skipped(1)));
        // Use the file's: B's entry takes the counter and the note, and is
        // otherwise itself — its star, its place, when it was added — as
        // changed now.
        let (edited, report) = prepared.apply(&phone_b, &[UseIncoming], NOW).unwrap();
        assert_eq!(report, MergeReport { added: 0, updated: 1, skipped: 0 });
        assert_eq!(edited.entries, vec![Entry { counter: Some(40), note: on_a.note.clone(), updated_at: NOW, ..on_b.clone() }]);
        // Keep both: B's entry stays as it is, and A's copy is added
        // beside it — whole, with its own dates — under a new id.
        let (both, report) = prepared.apply(&phone_b, &[KeepBoth], NOW).unwrap();
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(both.entries, vec![on_b.clone(), Entry { id: the_id_after(id), ..on_a.clone() }]);

        // The same backup again. After "use the file's" there is nothing
        // left to choose; after "keep both" the vault has that version
        // elsewhere: either way nothing is asked and nothing changes.
        // After "keep the vault's" the question stands, and is asked
        // again.
        for after in [&edited, &both] {
            assert_eq!(import_asking_nothing(after, std::slice::from_ref(&on_a), NOW), (after.clone(), skipped(1)));
        }
        assert_eq!(prepare_import(&kept, vec![on_a.clone()]).conflicts(), prepared.conflicts());
        // And B's own backup, into B as "keep both" left it, is B's entry
        // by its id — nothing to choose — and nothing more.
        assert_eq!(import_asking_nothing(&both, &[on_b], NOW), (both.clone(), skipped(1)));
    }

    #[test]
    fn merge_rule1_a_name_is_offered_only_where_the_file_has_one_that_is_not_the_vaults() {
        let id = Uuid::new_v4();
        let here = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 100);
        let unnamed_here = Entry { issuer: None, ..here.clone() };
        let copy = |issuer: Option<&str>, account: &str| Entry {
            issuer: issuer.map(str::to_string),
            account: account.to_string(),
            favorite: true,
            updated_at: 900,
            ..here.clone()
        };
        use Setting::{Account, Issuer};

        // (the vault's entry, the file's copy of it, what the copy offers)
        let cases: Vec<(&Entry, Entry, Vec<Setting>)> = vec![
            (&here, copy(Some("Example"), "alice"), vec![]),
            // Renamed in the file — or renamed here since the file was
            // made: the file's name is one the vault's entry has not got.
            (&here, copy(Some("Example Inc."), "alice"), vec![Issuer]),
            (&here, copy(Some("Example"), "alice@example.com"), vec![Account]),
            (&here, copy(Some("Bank"), "bob"), vec![Issuer, Account]),
            // A file that says nothing about a name offers no name: an
            // issuer that is absent or empty, an account name that is
            // empty.
            (&here, copy(None, "alice"), vec![]),
            (&here, copy(Some(""), "alice"), vec![]),
            (&here, copy(Some("Example"), ""), vec![]),
            (&here, copy(None, ""), vec![]),
            // The vault's entry has no issuer: one in the file is offered,
            // none in the file is not.
            (&unnamed_here, copy(Some("Example"), "alice"), vec![Issuer]),
            (&unnamed_here, copy(None, "alice"), vec![]),
            (&unnamed_here, copy(Some(""), "alice"), vec![]),
        ];
        for (in_the_vault, in_the_file, offered) in cases {
            let what = format!("{:?} / {:?} in the file", in_the_file.issuer, in_the_file.account);
            assert_eq!(offered_by_the_file(in_the_vault, &in_the_file), offered, "{what}");
            let vault = vault_of(vec![in_the_vault.clone()]);
            let prepared = prepare_import(&vault, vec![in_the_file.clone()]);
            if offered.is_empty() {
                assert_eq!(prepared.conflicts(), [], "{what}");
                assert_eq!(prepared.apply(&vault, &[], NOW).unwrap(), (vault.clone(), skipped(1)), "{what}");
                continue;
            }
            let asked: Vec<&Vec<Setting>> = prepared.conflicts().iter().map(|c| &c.differs).collect();
            assert_eq!(asked, [&offered], "{what}");
            // "Use the file's": the names the question showed, and
            // nothing else of the file's copy — not its star, not its date.
            let (edited, _) = prepared.apply(&vault, &[ConflictChoice::UseIncoming], NOW).unwrap();
            let expected = Entry {
                issuer: if offered.contains(&Issuer) { in_the_file.issuer.clone() } else { in_the_vault.issuer.clone() },
                account: if offered.contains(&Account) { in_the_file.account.clone() } else { in_the_vault.account.clone() },
                updated_at: NOW,
                ..in_the_vault.clone()
            };
            assert_eq!(edited.entries, vec![expected], "{what}");
            // And then the file's copy offers nothing more.
            assert_eq!(import_asking_nothing(&edited, &[in_the_file], NOW), (edited.clone(), skipped(1)), "{what}");
        }

        // Between two entries of one account under different ids the
        // names are never named: they are what made the two a pair.
        let eight = twin(&here, |e| e.digits = 8);
        assert_eq!(offered_by_the_file(&here, &eight), [Setting::Digits]);

        // A copy under another name whose version the vault has elsewhere
        // — an entry of that name, not itself in the file, with nothing to
        // choose — is skipped, not asked about.
        let renamed = copy(Some("Example"), "alice@example.com");
        let elsewhere = twin(&renamed, |e| e.note = Some("kept under its new name".to_string()));
        let vault = vault_of(vec![here.clone(), elsewhere]);
        assert_eq!(import_asking_nothing(&vault, &[renamed], NOW), (vault.clone(), skipped(1)));
    }

    #[test]
    fn merge_rule1_another_secret_under_the_id_of_a_live_entry_is_another_entry_and_no_answer_takes_a_seed_away() {
        // A secret is never changed once an entry exists, so no file this
        // app writes holds an entry's id with another secret. A file from
        // elsewhere may. Its entry is then not the vault's entry: it never
        // replaces it, edits it or is asked about against it.
        let id = Uuid::new_v4();
        let here = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 100);
        let vault = vault_of(vec![here.clone()]);
        let added_one = MergeReport { added: 1, updated: 0, skipped: 0 };

        // Another account altogether under that id, and the vault's own
        // names with another secret: each is new here, and comes in under
        // a new id. The vault's entry is as it was.
        let another_account = entry(id, "Bank", "mallory", "KRSXG5CTMVRXEZLU", 900);
        let same_names = Entry { secret: "KRSXG5CTMVRXEZLU".into(), digits: 8, updated_at: 900, ..here.clone() };
        for in_the_file in [another_account.clone(), same_names] {
            let (merged, report) = import_asking_nothing(&vault, std::slice::from_ref(&in_the_file), NOW);
            assert_eq!(report, added_one);
            assert_eq!(merged.entries, vec![here.clone(), Entry { id: the_id_after(id), ..in_the_file.clone() }]);
            // The same file again: the vault has that entry now, under the
            // id it was given, and it is not added a second time.
            assert_eq!(import_asking_nothing(&merged, &[in_the_file], NOW), (merged.clone(), skipped(1)));
        }

        // It can be the same account as *another* entry of the vault. Then
        // it is asked about against that one — found by account, as an
        // entry with any other id would be — and whatever is answered,
        // both of the vault's seeds are still there, each on its entry.
        let bob = entry(Uuid::new_v4(), "Example", "bob", "KRSXG5CTMVRXEZLU", 100);
        let two = vault_of(vec![here.clone(), bob.clone()]);
        let bobs_under_alices_id = Entry { id, digits: 8, ..bob.clone() };
        let prepared = prepare_import(&two, vec![bobs_under_alices_id.clone()]);
        assert_eq!(prepared.conflicts().iter().map(|c| (c.existing_id, c.differs.clone())).collect::<Vec<_>>(), [(bob.id, vec![Setting::Digits])]);
        for choice in [ConflictChoice::KeepExisting, ConflictChoice::UseIncoming, ConflictChoice::KeepBoth] {
            let (merged, _) = prepared.apply(&two, &[choice], NOW).unwrap();
            assert_eq!(merged.entries[0], here, "{choice:?}");
            assert!(merged.entries[1].id == bob.id && merged.entries[1].secret == bob.secret, "{choice:?}");
            match choice {
                ConflictChoice::KeepExisting => assert_eq!(merged.entries, two.entries),
                ConflictChoice::UseIncoming => assert_eq!(merged.entries[1], Entry { digits: 8, updated_at: NOW, ..bob.clone() }),
                // Added beside bob — and not under alice's id.
                ConflictChoice::KeepBoth => {
                    assert_eq!(merged.entries[2], Entry { id: the_id_after(id), ..bobs_under_alices_id.clone() });
                }
            }
        }

        // And the vault's entry whose id the file uses for something else
        // is not "in the file": the file's other entries of its account
        // are measured against it, and asked about.
        let alice_with_eight = twin(&here, |e| e.digits = 8);
        let prepared = prepare_import(&vault, vec![another_account, alice_with_eight.clone()]);
        assert_eq!(prepared.conflicts().iter().map(|c| c.existing_id).collect::<Vec<_>>(), [id]);
        assert_eq!(prepared.forecast(), ImportForecast { added: 1, skipped: 0 });
        // (With the file holding the vault's entry itself under that id,
        // the eight-digit one is the file's other account of that name,
        // and comes in without a question.)
        let (_, report) = import_asking_nothing(&vault, &[here.clone(), alice_with_eight], NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 1 });
    }

    #[test]
    fn an_entry_that_cannot_come_in_under_its_own_id_is_given_one_that_nothing_uses() {
        // Five entries of the vault under the ids 100, 101, 104, 200 and
        // 201; 102 was deleted here. The file uses 100, 200 and 201 for
        // other accounts — other secrets — and also holds an entry under
        // 103, twice, and one under 105.
        let id = |n: u128| Uuid::from_u128(n);
        let here = |n: u128| entry(id(n), "Example", &format!("here {n}"), "JBSWY3DPEHPK3PXP", 100);
        let theirs = |n: u128, updated_at: i64| entry(id(n), "Elsewhere", &format!("theirs {n}"), "KRSXG5CTMVRXEZLU", updated_at);
        let mut vault = vault_of(vec![here(100), here(101), here(104), here(200), here(201)]);
        vault.tombstones.push(Tombstone { id: id(102), deleted_at: 50 });
        let file = [theirs(100, 9), theirs(103, 9), theirs(103, 5), theirs(105, 9), theirs(200, 9), theirs(201, 9)];

        let (merged, report) = import_asking_nothing(&vault, &file, NOW);
        assert_eq!(report, MergeReport { added: 5, updated: 0, skipped: 1 });
        let came_in_as: Vec<(String, u128)> = merged.entries[5..].iter().map(|e| (e.account.clone(), e.id.as_u128())).collect();
        assert_eq!(
            came_in_as,
            [
                // 100 is the vault's. Counted up from it: 101 is live, 102
                // is deleted here, 103 is an entry of the file, 104 is
                // live, 105 is an entry of the file — 106.
                ("theirs 100".to_string(), 106),
                // Not live here: under their own ids.
                ("theirs 103".to_string(), 103),
                ("theirs 105".to_string(), 105),
                // 200 and 201 are the vault's. Counted on from the last
                // one given, not from their own ids: 107 and 108.
                ("theirs 200".to_string(), 107),
                ("theirs 201".to_string(), 108),
            ]
        );
        // Every id means one thing afterwards, and the deleted one is
        // still deleted.
        let ids = ids_of(&merged);
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len());
        assert_eq!(merged.tombstones, vault.tombstones);
        assert_eq!(merged.entries[..5], vault.entries[..]);
    }

    #[test]
    fn merge_rule2_no_id_match_same_secret_issuer_account_and_settings_is_skipped_without_a_question() {
        let existing = vault_of(vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)]);
        // Different id, but same secret/issuer/account — and the same
        // settings: there is nothing to choose between.
        let incoming = entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 500);

        let (merged, report) = import_asking_nothing(&existing, &[incoming], NOW);
        assert_eq!(merged, existing, "existing entry is kept, not overwritten");
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });
    }

    #[test]
    fn merge_rule3_an_entry_deleted_here_is_restored_whatever_the_timestamps_say() {
        // The account was deleted at 500; the backup being imported was
        // made before that and has it as of 100. Until 2026-12-11 "the
        // newer one wins" made this a skip: the user imported their backup
        // and the account stayed gone, with nothing on screen to say why.
        let id = Uuid::new_v4();
        let from_the_backup = entry(id, "Example", "alice@example.com", "SECRETAAAA", 100);
        let mut existing = vault_of(vec![entry(Uuid::new_v4(), "Other", "bob@example.com", "SECRETBBBB", 50)]);
        existing.tombstones.push(Tombstone { id, deleted_at: 500 });

        let (merged, report) = import_asking_nothing(&existing, std::slice::from_ref(&from_the_backup), NOW);

        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 }, "a restored account is an added one");
        assert!(merged.tombstones.is_empty(), "the marker is gone: the entry is not deleted any more");
        assert_eq!(merged.entries.len(), 2);
        let restored = &merged.entries[1];
        // Everything about it is as the backup had it…
        assert_eq!(Entry { updated_at: 100, ..restored.clone() }, from_the_backup);
        // …except that it changed here, now: later than the delete, and
        // later than any export made while it was gone.
        assert_eq!(restored.updated_at, NOW);
    }

    #[test]
    fn merge_rule3_restores_also_when_the_backup_copy_is_the_newer_one_and_keeps_its_time() {
        // Deleted here at 500, edited somewhere else at 20,000 — later than
        // the import itself. Restored all the same, and its own, later
        // timestamp is not moved back.
        let id = Uuid::new_v4();
        let mut existing = vault_of(Vec::new());
        existing.tombstones.push(Tombstone { id, deleted_at: 500 });
        let edited_later = entry(id, "Example", "alice@example.com", "SECRETAAAA", 20_000);

        let (merged, report) = import_asking_nothing(&existing, std::slice::from_ref(&edited_later), NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(merged.entries, vec![edited_later]);
        assert!(merged.tombstones.is_empty());
    }

    #[test]
    fn merge_rule3_does_not_restore_beside_an_identical_copy_the_user_already_added_back() {
        // Deleted, then added again by hand (a new id, the same account,
        // the same settings). The old backup's copy is that same account,
        // exactly: skipped under rule 2, not a second entry.
        let old_id = Uuid::new_v4();
        let added_back = entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 900);
        let mut existing = vault_of(vec![added_back]);
        existing.tombstones.push(Tombstone { id: old_id, deleted_at: 500 });

        let from_the_backup = entry(old_id, "Example", "alice@example.com", "SECRETAAAA", 100);
        let (merged, report) = import_asking_nothing(&existing, &[from_the_backup], NOW);

        assert_eq!(merged, existing, "nothing changes — the marker for the old id included");
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });
    }

    #[test]
    fn merge_rule3_a_deleted_entry_added_back_with_other_settings_is_asked_about_like_any_other() {
        // Deleted, then added again by hand — this time with eight digits.
        // The old backup has it with six, under the id that was deleted.
        let old_id = Uuid::new_v4();
        let mut added_back = entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 900);
        added_back.digits = 8;
        let mut existing = vault_of(vec![added_back.clone()]);
        existing.tombstones.push(Tombstone { id: old_id, deleted_at: 500 });
        existing.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 600 });
        let from_the_backup = entry(old_id, "Example", "alice@example.com", "SECRETAAAA", 100);
        let file = std::slice::from_ref(&from_the_backup);

        let prepared = prepare_import(&existing, file.to_vec());
        assert_eq!(prepared.conflicts().len(), 1, "one question: which of the two");
        assert_eq!(prepared.conflicts()[0].existing_id, added_back.id);
        assert_eq!(prepared.conflicts()[0].differs, [Setting::Digits]);
        assert_eq!(prepared.forecast(), ImportForecast::default(), "and nothing else to do");

        // Keep the vault's: nothing changes, and the entry stays deleted.
        let (kept, report) = import_choosing(&existing, file, &[ConflictChoice::KeepExisting], NOW);
        assert_eq!(kept, existing);
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });

        // Use the file's: the one added back takes the backup's digits —
        // what the question showed — and is otherwise itself. The id that
        // was deleted stays deleted — nothing came back under it.
        let (used, report) = import_choosing(&existing, file, &[ConflictChoice::UseIncoming], NOW);
        assert_eq!(report, MergeReport { added: 0, updated: 1, skipped: 0 });
        assert_eq!(used.entries, vec![Entry { digits: 6, updated_at: NOW, ..added_back.clone() }]);
        assert_eq!(used.tombstones, existing.tombstones, "the marker of the old id is still there");

        // Keep both: the one from the backup comes back under its own id —
        // which is rule 3: its marker goes, and it changed here, now.
        let (both, report) = import_choosing(&existing, file, &[ConflictChoice::KeepBoth], NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(both.entries, vec![added_back.clone(), Entry { updated_at: NOW, ..from_the_backup.clone() }]);
        assert_eq!(both.tombstones, existing.tombstones[1..], "only the marker of the entry that came back is gone");

        // A copy edited somewhere else later than this import keeps its
        // own time, as any restored entry does.
        let edited_later = Entry { updated_at: NOW + 5, ..from_the_backup.clone() };
        let (both, _) = import_choosing(&existing, std::slice::from_ref(&edited_later), &[ConflictChoice::KeepBoth], NOW);
        assert_eq!(both.entries[1], edited_later);
    }

    #[test]
    fn merge_rule3_a_tombstone_in_an_imported_file_never_deletes_a_live_entry() {
        // An export from another phone on which this account was deleted
        // *after* this phone last touched it. Under the old rule 3 that
        // newer tombstone deleted the account here. An import adds and
        // restores; it never deletes.
        let id = Uuid::new_v4();
        let key = crypto::VaultKey::generate();
        let wrapped = crypto::wrap_key_with_passphrase_params(&key, PASSPHRASE, FAST).unwrap();
        let other_id = Uuid::new_v4();
        let file = seal_raw_bytes(
            &serde_json::to_vec(&payload_of(vec![
                serde_json::json!({ "id": id, "deleted_at": 9_000 }),
                live_json(other_id, "new@example.com", "SECRETNEW00"),
                serde_json::json!({ "id": Uuid::new_v4(), "deleted_at": 9_000 }),
            ]))
            .unwrap(),
            &key,
            vec![Slot::from_passphrase(&wrapped)],
            &[],
        );
        let imported = open_vault_with_passphrase(&file, PASSPHRASE).unwrap();
        assert_eq!(imported.tombstones.len(), 2, "the file's tombstones are read…");

        let existing = vault_of(vec![entry(id, "Example", "alice@example.com", "SECRETAAAA", 100)]);
        // …and that is all that happens to them: `merge_entries` takes the
        // file's live entries and has no parameter a tombstone could come
        // in through.
        let (merged, report) = import_asking_nothing(&existing, &imported.entries, NOW);

        assert_eq!(merged.entries.len(), 2);
        assert_eq!(merged.entries[0], existing.entries[0], "still there, still live, untouched");
        assert_eq!(merged.entries[1].id, other_id);
        assert!(merged.tombstones.is_empty(), "the file's tombstones are not kept either");
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 }, "and they are not counted");
    }

    #[test]
    fn merge_a_deleted_account_is_never_a_duplicate_so_adding_it_again_adds_it() {
        // The account was deleted: all that is left is a marker with an id.
        // The same account arriving again from anywhere else — a QR code, a
        // list, another app's export, all of which give it a fresh id — has
        // nothing to be a duplicate *of*.
        let mut existing = vault_of(Vec::new());
        existing.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 500 });
        assert_eq!(find_duplicate(&existing.entries, "SECRETAAAA", Some("Example"), "alice@example.com"), None);

        let again = entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 600);
        let (merged, report) = import_asking_nothing(&existing, std::slice::from_ref(&again), NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(merged.entries, vec![again], "a new id matched no marker, so it is taken as it is");
        assert_eq!(merged.tombstones, existing.tombstones, "the old marker is a different id and stays");
    }

    #[test]
    fn merge_new_entry_with_no_match_at_all_is_added() {
        let existing = vault_of(vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)]);
        let new_entry = entry(Uuid::new_v4(), "Other", "carol@example.com", "SECRETBBBB", 50);

        let (merged, report) = import_asking_nothing(&existing, std::slice::from_ref(&new_entry), NOW);
        assert_eq!(merged.entries.len(), 2);
        assert!(merged.entries.contains(&new_entry));
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
    }

    #[test]
    fn merge_changes_nothing_of_the_vault_but_its_entries() {
        // The vault's id, the tombstones no incoming entry restores, and
        // everything it carries for a later version come through a merge
        // exactly as they were: an import brings in entries, nothing else.
        let mut existing = vault_of(vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)]);
        existing.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 500 });
        existing.carried = carried_sample();

        let incoming = entry(Uuid::new_v4(), "Other", "carol@example.com", "SECRETBBBB", 50);
        let (merged, _) = import_asking_nothing(&existing, &[incoming], NOW);

        assert_eq!(merged.vault_id, existing.vault_id);
        assert_eq!(merged.tombstones, existing.tombstones);
        assert_eq!(merged.carried, existing.carried);
        assert_eq!(merged.entries.len(), 2);
    }

    // ---- Rule 2: the import asks which one to keep (owner, 2026-12-12) -----
    //
    // Until then an incoming entry with the secret, issuer and account of a
    // live one was a duplicate and was dropped — and "a live one" included
    // the entries the same import had just added. A backup of a vault in
    // which the user had kept two accounts side by side came back with one
    // of each pair missing.
    //
    // One comparison decides everything here (`offered_by_the_file`): what
    // the file's entry has that the vault's has not. Nothing — skipped. A
    // vault entry the file has everything of — the file's own, nobody's
    // candidate. Something — asked; and "use the file's" takes exactly that
    // something.

    /// The same account as `of` — its secret, issuer and account name —
    /// under an id of its own, with `change` made to it.
    fn twin(of: &Entry, change: impl FnOnce(&mut Entry)) -> Entry {
        let mut twin = of.clone();
        twin.id = Uuid::new_v4();
        change(&mut twin);
        twin
    }

    fn as_hotp(entry: &mut Entry, counter: Option<u64>) {
        entry.entry_type = EntryType::Hotp;
        entry.period = None;
        entry.counter = counter;
    }

    /// The six accounts of the review of 2026-12-12: three pairs the user
    /// kept with "Keep both" — the same secret, issuer and account twice,
    /// the second one with eight digits, as an HOTP entry, and with a note.
    fn three_pairs() -> Vec<Entry> {
        let first = entry(Uuid::new_v4(), "GitHub", "alice", "JBSWY3DPEHPK3PXP", 100);
        let second = entry(Uuid::new_v4(), "Example", "bob", "KRSXG5CTMVRXEZLU", 100);
        let third = entry(Uuid::new_v4(), "Mail", "carol", "MZXW6YTBOI", 100);
        vec![
            first.clone(),
            twin(&first, |e| e.digits = 8),
            second.clone(),
            twin(&second, |e| as_hotp(e, Some(7))),
            third.clone(),
            twin(&third, |e| e.note = Some("the one for work".to_string())),
        ]
    }

    fn ids_of(vault: &VaultContents) -> Vec<Uuid> {
        vault.entries.iter().map(|e| e.id).collect()
    }

    #[test]
    fn the_entries_of_one_file_are_never_duplicates_of_each_other() {
        // The review's reproduction: six accounts, three pairs, into an
        // empty vault. It came back "3 added, 3 skipped" — without the
        // eight-digit twin, the HOTP twin and the note.
        let file = three_pairs();
        let (merged, report) = import_asking_nothing(&vault_of(Vec::new()), &file, NOW);
        assert_eq!(report, MergeReport { added: 6, updated: 0, skipped: 0 });
        assert_eq!(merged.entries, file, "all six, as the file has them, in its order");

        // Into a vault that holds other accounts: the same.
        let others = vault_of(vec![entry(Uuid::new_v4(), "Other", "dave", "ONSWG4TFOQ", 100)]);
        let (merged, report) = import_asking_nothing(&others, &file, NOW);
        assert_eq!(report, MergeReport { added: 6, updated: 0, skipped: 0 });
        assert_eq!(merged.entries[1..], file[..]);

        // Two entries of a file that are the same in every setting are not
        // each other's duplicates either: the file has two, and two come in.
        let one = entry(Uuid::new_v4(), "Example", "erin", "JBSWY3DPEHPK3PXP", 100);
        let exact_twins = vec![one.clone(), twin(&one, |_| {}), twin(&one, |_| {})];
        let (merged, report) = import_asking_nothing(&vault_of(Vec::new()), &exact_twins, NOW);
        assert_eq!(report, MergeReport { added: 3, updated: 0, skipped: 0 });
        assert_eq!(merged.entries, exact_twins);

        // Nor is an entry the duplicate of the one the file holds under
        // the vault entry's own id. That one is the vault's entry — here
        // with another digit count, so it is asked about — and the file's
        // other entry of that account is another account, which comes in
        // whatever is answered.
        let here = entry(Uuid::new_v4(), "Example", "frank", "KRSXG5CTMVRXEZLU", 100);
        let its_copy = Entry { digits: 8, updated_at: 200, ..here.clone() };
        let its_twin = twin(&here, |e| e.digits = 7);
        let vault = vault_of(vec![here.clone()]);
        let prepared = prepare_import(&vault, vec![its_copy, its_twin.clone()]);
        assert_eq!(prepared.conflicts().iter().map(|c| c.existing_id).collect::<Vec<_>>(), [here.id]);
        assert_eq!(prepared.forecast(), ImportForecast { added: 1, skipped: 0 });
        let (merged, report) = prepared.apply(&vault, &[ConflictChoice::UseIncoming], NOW).unwrap();
        assert_eq!(report, MergeReport { added: 1, updated: 1, skipped: 0 });
        assert_eq!(merged.entries, vec![Entry { digits: 8, updated_at: NOW, ..here.clone() }, its_twin]);

        // A consequence, written down in `FORMAT.md` §10 so that it is
        // not found later: if that other entry of the file is what the
        // vault's entry is now, it still comes in — it is the file's
        // other account — and with "keep the vault's" for the first, the
        // vault has two entries alike.
        let its_copy = Entry { digits: 8, ..here.clone() };
        let alike = twin(&here, |_| {});
        let prepared = prepare_import(&vault, vec![its_copy, alike.clone()]);
        assert_eq!(prepared.conflicts().len(), 1);
        let (merged, report) = prepared.apply(&vault, &[ConflictChoice::KeepExisting], NOW).unwrap();
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 1 });
        assert_eq!(merged.entries, vec![here.clone(), alike.clone()]);
        assert!(merged.entries[0].shows_the_same_codes_as(&merged.entries[1]));
    }

    #[test]
    fn a_backup_restored_onto_the_vault_it_was_made_from_keeps_both_of_every_pair() {
        let file = three_pairs();
        let firsts = || vec![file[0].clone(), file[2].clone(), file[4].clone()];
        let twins = || vec![file[1].clone(), file[3].clone(), file[5].clone()];

        // The vault still has all six: each is found by its id, nothing is
        // asked and nothing changes.
        let all = vault_of(file.clone());
        let (merged, report) = import_asking_nothing(&all, &file, NOW);
        assert_eq!(merged, all);
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 6 });

        // The vault has the first of each pair and never had the twins.
        // Each twin has the secret, issuer and account of an entry here —
        // but that entry is in the file too, under its own id: the twin is
        // the file's *other* account of that name, not a second copy of
        // this one. All three come in, and nothing is asked. (Measured
        // against the vault's entry, each would have been a question — and
        // before 2026-12-12, dropped.)
        let without_the_twins = vault_of(firsts());
        let (merged, report) = import_asking_nothing(&without_the_twins, &file, NOW);
        assert_eq!(report, MergeReport { added: 3, updated: 0, skipped: 3 });
        assert_eq!(merged.entries, [firsts(), twins()].concat());

        // The twins were deleted here after the backup was made: they come
        // back (rule 3), as changed now.
        let mut twins_deleted = vault_of(firsts());
        twins_deleted.tombstones = twins().iter().map(|e| Tombstone { id: e.id, deleted_at: 500 }).collect();
        let (merged, report) = import_asking_nothing(&twins_deleted, &file, NOW);
        assert_eq!(report, MergeReport { added: 3, updated: 0, skipped: 3 });
        assert!(merged.tombstones.is_empty());
        let restored: Vec<Entry> = twins().into_iter().map(|e| Entry { updated_at: NOW, ..e }).collect();
        assert_eq!(merged.entries, [firsts(), restored].concat());

        // The vault's own copies were edited after the backup: they stay as
        // edited (rule 1), and the twins still come in.
        let mut edited = vault_of(firsts());
        for entry in &mut edited.entries {
            entry.note = Some("edited since".to_string());
            entry.updated_at = 900;
        }
        let (merged, report) = import_asking_nothing(&edited, &file, NOW);
        assert_eq!(report, MergeReport { added: 3, updated: 0, skipped: 3 });
        assert_eq!(merged.entries, [edited.entries.clone(), twins()].concat());

        // The contrast, so that the exception is seen to be what decided
        // it: a file holding the twins *without* the vault's own entries.
        // Now each is measured against the vault's entry of that account,
        // offers something it has not got, and is asked about.
        let prepared = prepare_import(&without_the_twins, twins());
        assert_eq!(
            prepared.conflicts().iter().map(|c| c.existing_id).collect::<Vec<_>>(),
            firsts().iter().map(|e| e.id).collect::<Vec<_>>()
        );
        assert_eq!(prepared.forecast(), ImportForecast::default());
    }

    #[test]
    fn an_entry_that_offers_nothing_the_vaults_has_not_got_is_skipped_without_a_question() {
        // (what is different about the file's entry, the vault's entry, the
        // change that makes the file's) — none of it something the vault's
        // entry lacks.
        let totp = entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 100);
        let totp_without_a_period = Entry { period: None, ..totp.clone() };
        let hotp = |counter: Option<u64>| {
            let mut e = entry(Uuid::new_v4(), "Example", "bob", "KRSXG5CTMVRXEZLU", 100);
            as_hotp(&mut e, counter);
            e
        };
        let noted = |note: Option<&str>| Entry { note: note.map(str::to_string), ..totp.clone() };

        type Change = Box<dyn Fn(&mut Entry)>;
        let cases: Vec<(&str, Entry, Change)> = vec![
            ("nothing at all", totp.clone(), Box::new(|_| {})),
            ("no period, where the vault says 30", totp.clone(), Box::new(|e| e.period = None)),
            ("a period of 30, where the vault gives none", totp_without_a_period.clone(), Box::new(|e| e.period = Some(30))),
            ("no period on either", totp_without_a_period, Box::new(|_| {})),
            ("no counter, where the vault says 0", hotp(Some(0)), Box::new(|e| e.counter = None)),
            ("a counter of 0, where the vault gives none", hotp(None), Box::new(|e| e.counter = Some(0))),
            ("the same counter", hotp(Some(41)), Box::new(|_| {})),
            // A counter that is behind: the vault's has moved on since the
            // file was made. The file has nothing to offer there — least of
            // all a counter to go back to.
            ("a counter behind the vault's", hotp(Some(41)), Box::new(|e| e.counter = Some(3))),
            ("a counter one behind", hotp(Some(41)), Box::new(|e| e.counter = Some(40))),
            ("no counter, where the vault's is at 41", hotp(Some(41)), Box::new(|e| e.counter = None)),
            ("no note, where the vault has an empty one", noted(Some("")), Box::new(|e| e.note = None)),
            ("an empty note, where the vault has none", noted(None), Box::new(|e| e.note = Some(String::new()))),
            ("the same note", noted(Some("the same")), Box::new(|_| {})),
            // A file that says nothing about the note — most formats carry
            // none — does not differ in the note.
            ("no note, where the vault has one", noted(Some("mine")), Box::new(|e| e.note = None)),
            ("an empty note, where the vault has one", noted(Some("mine")), Box::new(|e| e.note = Some(String::new()))),
            // Not settings at all: how the account is organised, when it
            // was made and changed, and what a later version stored on it.
            ("favorite", totp.clone(), Box::new(|e| e.favorite = true)),
            ("sort", totp.clone(), Box::new(|e| e.sort = 99)),
            ("created_at", totp.clone(), Box::new(|e| e.created_at = 7)),
            ("updated_at", totp.clone(), Box::new(|e| e.updated_at = 9_999)),
            ("unknown fields", totp.clone(), Box::new(|e| { e.ext.insert("later".to_string(), serde_json::json!(1)); })),
            // A counter means nothing on a TOTP entry, a period nothing on
            // an HOTP one: neither is read, so neither is a difference.
            ("a counter on a TOTP entry", totp.clone(), Box::new(|e| e.counter = Some(9))),
            ("a period on an HOTP entry", hotp(Some(3)), Box::new(|e| e.period = Some(60))),
        ];

        for (what, in_the_vault, change) in cases {
            let in_the_file = twin(&in_the_vault, change);
            assert_eq!(offered_by_the_file(&in_the_vault, &in_the_file), [], "{what}");

            let existing = vault_of(vec![in_the_vault]);
            let (merged, report) = import_asking_nothing(&existing, &[in_the_file], NOW);
            assert_eq!(merged, existing, "{what}: the vault is as it was");
            assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 }, "{what}");
        }
    }

    #[test]
    fn an_entry_that_offers_something_the_vaults_has_not_got_is_asked_about_and_what_it_is_is_named() {
        let totp = entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 100);
        let hotp = {
            let mut e = entry(Uuid::new_v4(), "Example", "bob", "KRSXG5CTMVRXEZLU", 100);
            as_hotp(&mut e, Some(5));
            e
        };
        let noted = Entry { note: Some("mine".to_string()), ..totp.clone() };

        type Change = Box<dyn Fn(&mut Entry)>;
        let cases: Vec<(&str, Entry, Change, Vec<Setting>)> = vec![
            ("digits", totp.clone(), Box::new(|e| e.digits = 8), vec![Setting::Digits]),
            ("algorithm", totp.clone(), Box::new(|e| e.algorithm = Algorithm::Sha512), vec![Setting::Algorithm]),
            ("period", totp.clone(), Box::new(|e| e.period = Some(60)), vec![Setting::Period]),
            (
                "a period of 60 against none, which is 30",
                Entry { period: None, ..totp.clone() },
                Box::new(|e| e.period = Some(60)),
                vec![Setting::Period],
            ),
            // A counter that is ahead — and only that.
            ("a counter one ahead", hotp.clone(), Box::new(|e| e.counter = Some(6)), vec![Setting::Counter]),
            (
                "a counter, where the vault gives none and is at 0",
                Entry { counter: None, ..hotp.clone() },
                Box::new(|e| e.counter = Some(1)),
                vec![Setting::Counter],
            ),
            // A note of its own — and only that.
            ("a note, where the vault has none", totp.clone(), Box::new(|e| e.note = Some("theirs".to_string())), vec![Setting::Note]),
            (
                "a note, where the vault has an empty one",
                Entry { note: Some(String::new()), ..totp.clone() },
                Box::new(|e| e.note = Some("theirs".to_string())),
                vec![Setting::Note],
            ),
            ("another note", noted.clone(), Box::new(|e| e.note = Some("theirs".to_string())), vec![Setting::Note]),
            // Another type: one has a period and no counter, the other a
            // counter and no period. All three are named.
            (
                "HOTP where the vault has TOTP",
                totp.clone(),
                Box::new(|e| as_hotp(e, Some(0))),
                vec![Setting::Type, Setting::Period, Setting::Counter],
            ),
            (
                "TOTP where the vault has HOTP",
                hotp.clone(),
                Box::new(|e| { e.entry_type = EntryType::Totp; e.counter = None; e.period = Some(30); }),
                vec![Setting::Type, Setting::Period, Setting::Counter],
            ),
            // What is offered is named, and what is not is not: other
            // digits with no note; other digits with a counter behind.
            (
                "other digits and algorithm, and no note where the vault has one",
                noted.clone(),
                Box::new(|e| { e.digits = 7; e.algorithm = Algorithm::Sha256; e.note = None; }),
                vec![Setting::Algorithm, Setting::Digits],
            ),
            (
                "other digits, and a counter behind",
                hotp.clone(),
                Box::new(|e| { e.digits = 8; e.counter = Some(2); }),
                vec![Setting::Digits],
            ),
            (
                "everything",
                noted.clone(),
                Box::new(|e| { as_hotp(e, Some(1)); e.digits = 8; e.algorithm = Algorithm::Sha256; e.note = Some("x".to_string()); }),
                vec![Setting::Type, Setting::Algorithm, Setting::Digits, Setting::Period, Setting::Counter, Setting::Note],
            ),
        ];

        for (what, in_the_vault, change, differs) in cases {
            let in_the_file = twin(&in_the_vault, change);
            assert_eq!(offered_by_the_file(&in_the_vault, &in_the_file), differs, "{what}");

            let existing = vault_of(vec![in_the_vault.clone()]);
            let prepared = prepare_import(&existing, vec![in_the_file.clone()]);

            // One question, about that pair, saying what each side is and
            // what the file offers — and nothing else to do.
            let [conflict] = prepared.conflicts() else { panic!("{what}: one question, not {:?}", prepared.conflicts()) };
            assert_eq!(conflict.existing_id, in_the_vault.id, "{what}");
            assert_eq!(conflict.existing, in_the_vault.code_settings(), "{what}");
            assert_eq!(conflict.incoming, in_the_file.code_settings(), "{what}");
            assert_eq!(conflict.differs, differs, "{what}");
            assert_eq!(prepared.incoming_of(conflict), &in_the_file, "{what}");
            // The names shown for the pair can be read from either side.
            assert_eq!(
                (&prepared.incoming_of(conflict).issuer, &prepared.incoming_of(conflict).account),
                (&in_the_vault.issuer, &in_the_vault.account)
            );
            assert_eq!(prepared.forecast(), ImportForecast::default(), "{what}");

            // It cannot be carried out without an answer.
            assert_eq!(
                prepared.apply(&existing, &[], NOW),
                Err(ImportError::WrongChoiceCount { expected: 1, got: 0 }),
                "{what}"
            );
        }
    }

    #[test]
    fn what_a_file_offers_is_asked_one_way_only() {
        // The question is what the *file* has that the *vault* lacks. The
        // same two entries the other way round are another question, with
        // another answer.
        let behind = {
            let mut e = entry(Uuid::new_v4(), "Example", "bob", "KRSXG5CTMVRXEZLU", 100);
            as_hotp(&mut e, Some(5));
            e
        };
        let ahead = twin(&behind, |e| {
            e.counter = Some(40);
            e.note = Some("noted".to_string());
        });

        // In the vault: at 40, with a note. In the file: at 5, without.
        // The vault's entry has everything the file's has.
        assert_eq!(offered_by_the_file(&ahead, &behind), []);
        // In the vault: at 5, without a note. In the file: at 40, with one.
        assert_eq!(offered_by_the_file(&behind, &ahead), [Setting::Counter, Setting::Note]);

        let (merged, report) = import_asking_nothing(&vault_of(vec![ahead.clone()]), std::slice::from_ref(&behind), NOW);
        assert_eq!((merged.entries, report.skipped), (vec![ahead.clone()], 1));
        assert_eq!(prepare_import(&vault_of(vec![behind]), vec![ahead]).conflicts().len(), 1);
    }

    #[test]
    fn code_settings_are_an_entry_as_the_app_reads_it() {
        let totp = entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 100);
        let read = |e: &Entry| (e.code_settings().period, e.code_settings().counter);

        assert_eq!(read(&totp), (Some(30), None));
        assert_eq!(read(&Entry { period: None, ..totp.clone() }), (Some(DEFAULT_PERIOD_SECS), None));
        assert_eq!(read(&Entry { period: Some(45), counter: Some(9), ..totp.clone() }), (Some(45), None));

        let mut hotp = totp.clone();
        as_hotp(&mut hotp, None);
        assert_eq!(read(&hotp), (None, Some(0)));
        assert_eq!(read(&Entry { period: Some(60), counter: Some(12), ..hotp.clone() }), (None, Some(12)));

        let settings = Entry { algorithm: Algorithm::Sha256, digits: 8, ..totp }.code_settings();
        assert_eq!((settings.entry_type, settings.algorithm, settings.digits), (EntryType::Totp, Algorithm::Sha256, 8));
        assert_eq!(DEFAULT_PERIOD_SECS, 30);
    }

    /// A vault with the account an import will ask about in the middle of
    /// it — a favourite, placed, noted, carrying a field from a later
    /// version — and everything else a vault holds beside its entries; and
    /// the file's entry of that account, different in every setting and in
    /// everything that is not one.
    fn a_vault_and_the_files_entry_of_one_of_its_accounts() -> (VaultContents, Entry) {
        let mut asked_about = entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 400);
        asked_about.favorite = true;
        asked_about.sort = 5;
        asked_about.note = Some("mine".to_string());
        asked_about.ext.insert("later".to_string(), serde_json::json!({ "kept": true }));
        let mut vault = vault_of(vec![
            entry(Uuid::new_v4(), "Before", "bob", "KRSXG5CTMVRXEZLU", 100),
            asked_about.clone(),
            entry(Uuid::new_v4(), "After", "carol", "MZXW6YTBOI", 100),
        ]);
        vault.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 500 });
        vault.carried = carried_sample();

        let in_the_file = twin(&asked_about, |e| {
            e.digits = 8;
            e.algorithm = Algorithm::Sha256;
            e.period = Some(60);
            e.note = Some("theirs".to_string());
            e.favorite = false;
            e.sort = 0;
            e.created_at = 7;
            e.updated_at = 50;
            e.ext.clear();
            e.ext.insert("theirs".to_string(), serde_json::json!(2));
        });
        (vault, in_the_file)
    }

    #[test]
    fn keeping_the_vaults_entry_skips_the_files_and_changes_nothing() {
        let (vault, in_the_file) = a_vault_and_the_files_entry_of_one_of_its_accounts();
        let (merged, report) = import_choosing(&vault, &[in_the_file], &[ConflictChoice::KeepExisting], NOW);
        assert_eq!(merged, vault, "not an entry, not a marker, not a carried field");
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });
    }

    #[test]
    fn using_the_files_entry_edits_the_vaults_entry_in_exactly_what_was_shown_as_differing() {
        let (vault, in_the_file) = a_vault_and_the_files_entry_of_one_of_its_accounts();
        let asked_about = vault.entries[1].clone();
        let prepared = prepare_import(&vault, vec![in_the_file.clone()]);
        assert_eq!(
            prepared.conflicts()[0].differs,
            [Setting::Algorithm, Setting::Digits, Setting::Period, Setting::Note]
        );

        let (merged, report) = prepared.apply(&vault, &[ConflictChoice::UseIncoming], NOW).unwrap();
        assert_eq!(report, MergeReport { added: 0, updated: 1, skipped: 0 });

        // The vault's own entry, with the four things the question showed
        // taken from the file — and changed now. Everything else of it is
        // as it was: its id, that it is a favourite, where it stands in the
        // list, when it was made, and what a later version stored on it.
        // Nothing else of the file's entry came along: not its id, its
        // dates, its place, or its unknown fields.
        assert_eq!(
            merged.entries[1],
            Entry {
                algorithm: Algorithm::Sha256,
                digits: 8,
                period: Some(60),
                note: Some("theirs".to_string()),
                updated_at: NOW,
                ..asked_about.clone()
            }
        );
        assert!(merged.entries[1].favorite && merged.entries[1].sort == 5 && merged.entries[1].created_at == 1_000);
        assert_eq!(merged.entries[1].ext, asked_about.ext);

        // No id has gone and none has come: the same ids, in the same
        // places. The file entry's own id is not in the vault.
        assert_eq!(ids_of(&merged), ids_of(&vault));
        assert!(!ids_of(&merged).contains(&in_the_file.id));
        // Nothing else changed, and no marker was made: this is not a
        // delete.
        assert_eq!((&merged.entries[0], &merged.entries[2]), (&vault.entries[0], &vault.entries[2]));
        assert_eq!(merged.tombstones, vault.tombstones);
        assert_eq!((merged.vault_id, &merged.carried), (vault.vault_id, &vault.carried));

        // After it, the file has nothing more to offer that entry: the same
        // file again is skipped without a question.
        assert_eq!(offered_by_the_file(&merged.entries[1], &in_the_file), []);
        let (again, report) = import_asking_nothing(&merged, std::slice::from_ref(&in_the_file), NOW + 1);
        assert_eq!((again, report), (merged.clone(), MergeReport { added: 0, updated: 0, skipped: 1 }));

        // The time is the import's even when the file's entry claims a
        // later one.
        let dated_later = Entry { updated_at: NOW + 1_000, ..in_the_file };
        let (merged, _) = import_choosing(&vault, &[dated_later], &[ConflictChoice::UseIncoming], NOW);
        assert_eq!(merged.entries[1].updated_at, NOW);
    }

    #[test]
    fn using_the_files_entry_takes_nothing_that_was_not_shown_as_differing() {
        use ConflictChoice::UseIncoming;
        // (what, the vault's entry, the change that makes the file's, what
        // is shown as differing, and what the vault's entry is afterwards
        // — apart from `updated_at`, which is the time of the import)
        let noted = Entry {
            note: Some("mine".to_string()),
            favorite: true,
            sort: 3,
            ..entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 400)
        };
        let counting = {
            let mut e = noted.clone();
            e.id = Uuid::new_v4();
            as_hotp(&mut e, Some(40));
            e
        };
        type Change = Box<dyn Fn(&mut Entry)>;
        let cases: Vec<(&str, Entry, Change, Vec<Setting>, Change)> = vec![
            (
                "the file has no note: the vault's note stays",
                noted.clone(),
                Box::new(|e| { e.digits = 8; e.note = None; }),
                vec![Setting::Digits],
                Box::new(|e| e.digits = 8),
            ),
            (
                "the file has an empty note: the vault's note stays",
                noted.clone(),
                Box::new(|e| { e.digits = 8; e.note = Some(String::new()); }),
                vec![Setting::Digits],
                Box::new(|e| e.digits = 8),
            ),
            (
                "the file has a note of its own: it is taken",
                noted.clone(),
                Box::new(|e| e.note = Some("theirs".to_string())),
                vec![Setting::Note],
                Box::new(|e| e.note = Some("theirs".to_string())),
            ),
            (
                "the file's counter is behind: the vault's counter stays",
                counting.clone(),
                Box::new(|e| { e.digits = 8; e.counter = Some(5); }),
                vec![Setting::Digits],
                Box::new(|e| e.digits = 8),
            ),
            (
                "the file has no counter at all: the vault's counter stays",
                counting.clone(),
                Box::new(|e| { e.algorithm = Algorithm::Sha512; e.counter = None; }),
                vec![Setting::Algorithm],
                Box::new(|e| e.algorithm = Algorithm::Sha512),
            ),
            (
                "the file's counter is ahead: it is taken",
                counting.clone(),
                Box::new(|e| e.counter = Some(41)),
                vec![Setting::Counter],
                Box::new(|e| e.counter = Some(41)),
            ),
            (
                // Not only its value: the way it is written. A period of 30
                // written out, against none, is no difference — and using
                // the file's for the digits does not write one in.
                "the same period, written differently: left as the vault writes it",
                Entry { period: None, ..noted.clone() },
                Box::new(|e| { e.digits = 7; e.period = Some(30); }),
                vec![Setting::Digits],
                Box::new(|e| e.digits = 7),
            ),
            (
                "a period on the file's HOTP entry, which means nothing: not taken",
                counting.clone(),
                Box::new(|e| { e.digits = 7; e.period = Some(60); }),
                vec![Setting::Digits],
                Box::new(|e| e.digits = 7),
            ),
            (
                "another type: the type, and with it the period and the counter",
                noted.clone(),
                Box::new(|e| as_hotp(e, Some(9))),
                vec![Setting::Type, Setting::Period, Setting::Counter],
                Box::new(|e| as_hotp(e, Some(9))),
            ),
            (
                // From HOTP to TOTP there is no counter to keep ahead: the
                // entry stops counting.
                "TOTP where the vault has HOTP: its counter goes with its type",
                counting.clone(),
                Box::new(|e| { e.entry_type = EntryType::Totp; e.counter = None; e.period = Some(30); }),
                vec![Setting::Type, Setting::Period, Setting::Counter],
                Box::new(|e| { e.entry_type = EntryType::Totp; e.counter = None; e.period = Some(30); }),
            ),
        ];

        for (what, in_the_vault, change, differs, expected) in cases {
            let in_the_file = twin(&in_the_vault, |e| {
                change(e);
                // Whatever else the file's entry is — it is not asked for.
                e.favorite = false;
                e.sort = 77;
                e.created_at = 1;
                e.updated_at = 2;
                e.ext.insert("theirs".to_string(), serde_json::json!("not taken"));
            });
            let vault = vault_of(vec![in_the_vault.clone()]);
            let prepared = prepare_import(&vault, vec![in_the_file.clone()]);
            assert_eq!(prepared.conflicts()[0].differs, differs, "{what}");

            let (merged, report) = prepared.apply(&vault, &[UseIncoming], NOW).unwrap();
            assert_eq!(report, MergeReport { added: 0, updated: 1, skipped: 0 }, "{what}");
            let mut afterwards = in_the_vault.clone();
            expected(&mut afterwards);
            afterwards.updated_at = NOW;
            assert_eq!(merged.entries, vec![afterwards], "{what}");
            // And there is nothing left to choose.
            assert_eq!(offered_by_the_file(&merged.entries[0], &in_the_file), [], "{what}");
        }
    }

    #[test]
    fn keeping_both_adds_the_files_entry_as_it_is_beside_the_vaults() {
        let (vault, in_the_file) = a_vault_and_the_files_entry_of_one_of_its_accounts();
        let (merged, report) =
            import_choosing(&vault, std::slice::from_ref(&in_the_file), &[ConflictChoice::KeepBoth], NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });

        // The vault's entries exactly as they were, and after them the
        // file's exactly as the file has it — its own id, its own times,
        // whole.
        assert_eq!(merged.entries[..3], vault.entries[..]);
        assert_eq!(merged.entries[3..], [in_the_file]);
        assert_eq!(merged.tombstones, vault.tombstones);
        assert_eq!((merged.vault_id, &merged.carried), (vault.vault_id, &vault.carried));
    }

    #[test]
    fn several_entries_of_a_file_can_be_asked_about_against_one_vault_entry() {
        // The vault has the account with six digits; the file has it twice,
        // with seven and with eight. Each is its own question about the
        // same vault entry, answered on its own, in the file's order.
        use ConflictChoice::{KeepBoth, KeepExisting, UseIncoming};
        let here = Entry { favorite: true, ..entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 400) };
        let seven = twin(&here, |e| { e.digits = 7; e.favorite = false; });
        let eight = twin(&here, |e| { e.digits = 8; e.favorite = false; });
        let vault = vault_of(vec![here.clone()]);
        let file = [seven.clone(), eight.clone()];

        let prepared = prepare_import(&vault, file.to_vec());
        assert_eq!(prepared.conflicts().iter().map(|c| c.existing_id).collect::<Vec<_>>(), [here.id, here.id]);
        assert_eq!(prepared.conflicts().iter().map(|c| c.incoming.digits).collect::<Vec<_>>(), [7, 8]);
        // Both are measured against the vault's entry as it was — not the
        // second against what the first one's answer made of it.
        assert!(prepared.conflicts().iter().all(|c| c.existing.digits == 6 && c.differs == [Setting::Digits]));

        // The vault's entry, with the file's digits.
        let edited = |digits: u32| Entry { digits, updated_at: NOW, ..here.clone() };
        let counts = |added, updated, skipped| MergeReport { added, updated, skipped };

        let outcomes: Vec<([ConflictChoice; 2], Vec<Entry>, MergeReport)> = vec![
            ([KeepExisting, KeepExisting], vec![here.clone()], counts(0, 0, 2)),
            ([KeepExisting, UseIncoming], vec![edited(8)], counts(0, 1, 1)),
            ([KeepExisting, KeepBoth], vec![here.clone(), eight.clone()], counts(1, 0, 1)),
            ([UseIncoming, KeepExisting], vec![edited(7)], counts(0, 1, 1)),
            // "Use the file's" twice: the file has two, and both were asked
            // for. The first edits the vault's entry; the second does not
            // undo that — it comes in beside it, whole.
            ([UseIncoming, UseIncoming], vec![edited(7), eight.clone()], counts(1, 1, 0)),
            ([UseIncoming, KeepBoth], vec![edited(7), eight.clone()], counts(1, 1, 0)),
            ([KeepBoth, KeepExisting], vec![here.clone(), seven.clone()], counts(1, 0, 1)),
            ([KeepBoth, UseIncoming], vec![edited(8), seven.clone()], counts(1, 1, 0)),
            ([KeepBoth, KeepBoth], vec![here.clone(), seven.clone(), eight.clone()], counts(2, 0, 0)),
        ];
        assert_eq!(outcomes.len(), 9, "every pair of answers");

        for (choices, entries, report) in outcomes {
            let (merged, reported) = prepared.apply(&vault, &choices, NOW).unwrap();
            assert_eq!(merged.entries, entries, "{choices:?}");
            assert_eq!(reported, report, "{choices:?}");
            // Whatever is chosen: the vault entry's id is still live and
            // still a favourite, every id is there once, and every entry of
            // the file that was asked for is in the vault.
            let ids = ids_of(&merged);
            assert!(ids.contains(&here.id) && merged.entries[0].favorite, "{choices:?}");
            assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len(), "{choices:?}");
            for (choice, asked_for) in choices.iter().zip(&file) {
                let came_in = merged.entries.iter().any(|e| e.digits == asked_for.digits);
                assert_eq!(came_in, *choice != KeepExisting, "{choices:?}: the entry with {} digits", asked_for.digits);
            }
        }
    }

    #[test]
    fn a_vault_entry_whose_version_the_file_itself_holds_is_nobodys_candidate() {
        use ConflictChoice::UseIncoming;
        // The vault has the account with six digits. The file — from
        // another app, or another vault: none of the vault's ids is in it —
        // has it twice, kept side by side: with six digits, exactly as the
        // vault has it, and with eight.
        let here = entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 400);
        let same = twin(&here, |_| {});
        let eight = twin(&here, |e| e.digits = 8);
        let vault = vault_of(vec![here.clone()]);
        let counts = |added, updated, skipped| MergeReport { added, updated, skipped };

        // In either order — the entry that makes the vault's "also the
        // file's" may come after the other one — nothing is asked. The
        // six-digit entry is the vault's own; the eight-digit one is the
        // file's other account of that name, and comes in. (Asked about
        // against the vault's entry, "use the file's" would have left the
        // vault with one of the file's two — without the one both had.)
        for file in [vec![same.clone(), eight.clone()], vec![eight.clone(), same.clone()]] {
            let (merged, report) = import_asking_nothing(&vault, &file, NOW);
            assert_eq!(merged.entries, vec![here.clone(), eight.clone()]);
            assert_eq!(report, counts(1, 0, 1));
        }

        // "Holds its version" is the same one-way question as everywhere:
        // an entry of the file that has nothing the vault's has not got. A
        // file's entry that is behind in its counter and has no note still
        // holds a vault entry that has moved on and been annotated.
        let counting = {
            let mut e = entry(Uuid::new_v4(), "Example", "bob", "KRSXG5CTMVRXEZLU", 400);
            as_hotp(&mut e, Some(40));
            e.note = Some("mine".to_string());
            e
        };
        let as_exported_long_ago = twin(&counting, |e| { e.counter = Some(2); e.note = None; });
        let its_other = twin(&counting, |e| { e.digits = 8; e.counter = Some(2); e.note = None; });
        let (merged, report) =
            import_asking_nothing(&vault_of(vec![counting.clone()]), &[as_exported_long_ago, its_other.clone()], NOW);
        assert_eq!(merged.entries, vec![counting.clone(), its_other]);
        assert_eq!(report, counts(1, 0, 1));

        // Where the file does not hold the vault's version, there is
        // something to choose, and it is asked.
        let prepared = prepare_import(&vault, vec![eight.clone()]);
        assert_eq!(prepared.conflicts().len(), 1);
        let (edited, report) = prepared.apply(&vault, &[UseIncoming], NOW).unwrap();
        assert_eq!(edited.entries, vec![Entry { digits: 8, updated_at: NOW, ..here.clone() }]);
        assert_eq!(report, counts(0, 1, 0));

        // An entry of the file with six digits and a note of its own does
        // not hold the vault's version — it has something the vault's has
        // not — so both of the file's entries are asked about, against the
        // vault's.
        let noted = twin(&here, |e| e.note = Some("another version".to_string()));
        let prepared = prepare_import(&vault, vec![noted.clone(), eight.clone()]);
        assert_eq!(prepared.conflicts().iter().map(|c| c.existing_id).collect::<Vec<_>>(), [here.id, here.id]);
        let (both, report) = prepared.apply(&vault, &[UseIncoming, UseIncoming], NOW).unwrap();
        assert_eq!(
            both.entries,
            vec![Entry { note: Some("another version".to_string()), updated_at: NOW, ..here.clone() }, eight.clone()]
        );
        assert_eq!(report, counts(1, 1, 0));

        // With the vault holding the account twice — six digits, and seven
        // — and the file holding six and eight: the six-digit entry is
        // held by the file and is nobody's candidate; the seven-digit one
        // is not, and it is what the eight-digit entry is asked about.
        let seven = twin(&here, |e| e.digits = 7);
        let two = vault_of(vec![here.clone(), seven.clone()]);
        let prepared = prepare_import(&two, vec![same.clone(), eight.clone()]);
        assert_eq!(prepared.forecast(), ImportForecast { added: 0, skipped: 1 });
        assert_eq!(prepared.conflicts().iter().map(|c| (c.existing_id, c.existing.digits)).collect::<Vec<_>>(), [(seven.id, 7)]);

        // An entry the file holds under one of the vault's own ids counts
        // as an entry of the file here too: the vault has the account twice
        // with six digits, the file has one of those two by its id and an
        // eight-digit one. The other six-digit entry is held; nothing is
        // asked.
        let again = twin(&here, |_| {});
        let twice = vault_of(vec![here.clone(), again.clone()]);
        let (merged, report) = import_asking_nothing(&twice, &[here.clone(), eight.clone()], NOW);
        assert_eq!(merged.entries, vec![here, again, eight]);
        assert_eq!(report, counts(1, 0, 1));
    }

    #[test]
    fn an_entry_is_measured_against_what_the_vault_had_of_its_account_before_the_import() {
        // The vault has one account three times — kept side by side — with
        // seven digits, with eight, and with six and a note.
        let seven = Entry { digits: 7, ..entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 100) };
        let eight = twin(&seven, |e| e.digits = 8);
        let six_noted = twin(&seven, |e| { e.digits = 6; e.note = Some("noted".to_string()); });
        let vault = vault_of(vec![seven.clone(), eight.clone(), six_noted.clone()]);
        let skipped_one = (vault.clone(), MergeReport { added: 0, updated: 0, skipped: 1 });

        // One that any of the three has everything of — not only the first
        // — is skipped without a question.
        for same_as in [&seven, &eight, &six_noted] {
            assert_eq!(import_asking_nothing(&vault, &[twin(same_as, |_| {})], NOW), skipped_one);
        }
        // So is one with six digits and no note: the third has that, and a
        // note besides.
        assert_eq!(import_asking_nothing(&vault, &[twin(&six_noted, |e| e.note = None)], NOW), skipped_one);

        // One that none of them has everything of is asked about against
        // the first in the vault's order.
        let other = twin(&seven, |e| e.algorithm = Algorithm::Sha256);
        let prepared = prepare_import(&vault, vec![other.clone()]);
        assert_eq!(prepared.conflicts().len(), 1);
        assert_eq!((prepared.conflicts()[0].existing_id, &prepared.conflicts()[0].differs), (seven.id, &vec![Setting::Algorithm]));

        // An entry of the vault that is itself in the file, under its id,
        // is passed over: the first of the others is the one asked about.
        let prepared = prepare_import(&vault, vec![seven.clone(), other.clone()]);
        assert_eq!(prepared.conflicts().len(), 1);
        assert_eq!(prepared.conflicts()[0].existing_id, eight.id);
        assert_eq!(prepared.conflicts()[0].differs, [Setting::Algorithm, Setting::Digits]);
        assert_eq!(prepared.forecast(), ImportForecast { added: 0, skipped: 1 }, "the vault's own entry, as the vault has it");

        // And with all three of them in the file there is nothing left to
        // measure it against: it comes in.
        let file = vec![seven.clone(), eight.clone(), six_noted.clone(), other.clone()];
        let (merged, report) = import_asking_nothing(&vault, &file, NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 3 });
        assert_eq!(merged.entries, file);

        // What an earlier answer of the same import put in the vault is
        // not measured against either. The file has that entry twice; both
        // are asked about (neither is what the vault had), and using the
        // first does not make the second "what is there now" and skip it.
        let again = twin(&other, |_| {});
        let (merged, report) = import_choosing(
            &vault,
            &[other.clone(), again.clone()],
            &[ConflictChoice::UseIncoming, ConflictChoice::KeepBoth],
            NOW,
        );
        assert_eq!(report, MergeReport { added: 1, updated: 1, skipped: 0 });
        assert_eq!(merged.entries.len(), 4);
        assert_eq!(merged.entries[0], Entry { algorithm: Algorithm::Sha256, updated_at: NOW, ..seven });
        assert_eq!(merged.entries[3], again);
    }

    #[test]
    fn of_several_entries_of_a_file_with_one_id_and_one_secret_the_newest_is_the_one_considered() {
        // No file this app writes holds an id twice, and no importer makes
        // one. A file from elsewhere may. Entries it holds under one id
        // with one secret are one entry held more than once — whatever
        // else differs between them, the names included — and the file is
        // read as holding the newest, and of equals the earliest in the
        // file. (With other secrets they are other entries: the tests
        // after this one.)
        let id = Uuid::new_v4();
        let copy = |account: &str, updated_at: i64| entry(id, "Example", account, "JBSWY3DPEHPK3PXP", updated_at);
        let empty = vault_of(Vec::new());

        for (file, kept) in [
            (vec![copy("older", 5), copy("newer", 9)], "newer"),
            (vec![copy("newer", 9), copy("older", 5)], "newer"),
            (vec![copy("first", 7), copy("second", 7), copy("third", 7)], "first"),
            (vec![copy("a", 1), copy("b", 8), copy("c", 3), copy("d", 8)], "b"),
        ] {
            let (merged, report) = import_asking_nothing(&empty, &file, NOW);
            assert_eq!(merged.entries.iter().map(|e| e.account.as_str()).collect::<Vec<_>>(), [kept]);
            assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: file.len() - 1 });
        }

        // The id is live here: rule 1, once, with that newest copy — which
        // has another name than the vault's entry, and is asked about. The
        // older copy is not: it is not considered at all.
        let here = vault_of(vec![copy("here", 7)]);
        for file in [vec![copy("older", 5), copy("newer", 9)], vec![copy("newer", 9), copy("older", 5)]] {
            let prepared = prepare_import(&here, file);
            assert_eq!(prepared.forecast(), ImportForecast { added: 0, skipped: 1 });
            assert_eq!(prepared.conflicts().len(), 1);
            let (merged, report) = prepared.apply(&here, &[ConflictChoice::UseIncoming], NOW).unwrap();
            assert_eq!(merged.entries, vec![Entry { account: "newer".to_string(), updated_at: NOW, ..copy("here", 7) }]);
            assert_eq!(report, MergeReport { added: 0, updated: 1, skipped: 1 });
        }
        // Which copy is considered is all the dates decide: the newest of
        // the file's is the vault's own, and nothing is asked.
        let (merged, report) = import_asking_nothing(&here, &[copy("older", 5), copy("here", 6)], NOW);
        assert_eq!(merged, here);
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 2 });

        // The id was deleted here: restored once.
        let mut deleted = vault_of(Vec::new());
        deleted.tombstones.push(Tombstone { id, deleted_at: 500 });
        let (merged, report) = import_asking_nothing(&deleted, &[copy("older", 5), copy("newer", 9)], NOW);
        assert_eq!(merged.entries, vec![copy("newer", NOW)]);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 1 });
        assert!(merged.tombstones.is_empty());

        // And when the copy considered is asked about, the others are not:
        // an id is in the vault once whatever is answered. Nor does a copy
        // that is not considered count as "held by the file".
        let account = entry(Uuid::new_v4(), "Example", "alice", "KRSXG5CTMVRXEZLU", 100);
        let vault = vault_of(vec![account.clone()]);
        let other_id = Uuid::new_v4();
        let twice = [
            // The older copy is the vault's version exactly; the newer has
            // eight digits.
            Entry { id: other_id, updated_at: 5, ..account.clone() },
            Entry { id: other_id, digits: 8, updated_at: 9, ..account.clone() },
        ];
        let prepared = prepare_import(&vault, twice.to_vec());
        assert_eq!(prepared.conflicts().iter().map(|c| c.incoming.digits).collect::<Vec<_>>(), [8]);
        assert_eq!(prepared.forecast(), ImportForecast { added: 0, skipped: 1 });
        for choice in [ConflictChoice::KeepExisting, ConflictChoice::UseIncoming, ConflictChoice::KeepBoth] {
            let (merged, _) = prepared.apply(&vault, &[choice], NOW).unwrap();
            let ids = ids_of(&merged);
            assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len(), "{choice:?}");
            assert!(merged.entries.iter().all(|e| e.id != other_id || e.digits == 8), "{choice:?}: the older copy is not imported");
        }
    }

    // ---- A file that holds an id twice (owner, 2026-12-13) -----------------
    //
    // Until then a file was read as holding one entry of each id — the
    // newest — and a second account under an id was skipped without a row
    // or a question. Now: with one secret the newer stands, as it did;
    // with different secrets they are different accounts, every one of
    // them is considered, and all but one come in under a new id.

    #[test]
    fn two_different_accounts_a_file_holds_under_one_id_both_come_in_the_second_under_a_new_id() {
        // The case the review of 2026-12-12 reproduced, with a hand-made
        // file: two accounts — other names, other secrets — under one id.
        // It said "1 added, 1 skipped", and one of the two was not in the
        // vault. The owner's decision of 2026-12-13: both come in.
        let id = Uuid::from_u128(0x700);
        let alice = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 5);
        let bob = entry(id, "Other", "bob", "KRSXG5CTMVRXEZLU", 6);
        let empty = vault_of(Vec::new());

        // Whichever is first in the file keeps the id — not whichever was
        // changed later — and the other comes in whole, with its own
        // dates, under the next id nothing uses. Nothing is asked and
        // nothing is skipped.
        for (first, second) in [(&alice, &bob), (&bob, &alice)] {
            let file = [first.clone(), second.clone()];
            let (merged, report) = import_asking_nothing(&empty, &file, NOW);
            assert_eq!(report, MergeReport { added: 2, updated: 0, skipped: 0 });
            assert_eq!(merged.entries, vec![first.clone(), Entry { id: the_id_after(id), ..second.clone() }]);

            // The same file again: the first is the vault's entry of that
            // id, the second an account the vault has by now. Nothing
            // changes.
            assert_eq!(import_asking_nothing(&merged, &file, NOW), (merged.clone(), skipped(2)));
        }

        // The same names with another secret are another account too: it
        // is the secret that tells two entries under one id apart.
        let other_seed = Entry { secret: "KRSXG5CTMVRXEZLU".into(), ..alice.clone() };
        let (merged, report) = import_asking_nothing(&empty, &[alice.clone(), other_seed.clone()], NOW);
        assert_eq!(report, MergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(merged.entries, vec![alice, Entry { id: the_id_after(id), ..other_seed }]);
    }

    #[test]
    fn entries_under_one_id_are_one_entry_only_if_they_have_one_secret() {
        // Three entries under one id. Two have one secret and are one
        // entry held twice, although the later was renamed and given eight
        // digits: the newer stands and the older is skipped. The third has
        // the older one's names and another secret: another entry, which
        // comes in however old it is.
        let id = Uuid::from_u128(0x700);
        let older = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 5);
        let newer = Entry { account: "alice@work".to_string(), digits: 8, updated_at: 9, ..older.clone() };
        let other_seed = Entry { secret: "KRSXG5CTMVRXEZLU".into(), updated_at: 1, ..older.clone() };
        let empty = vault_of(Vec::new());

        let orders: [[&Entry; 3]; 6] = [
            [&older, &newer, &other_seed],
            [&older, &other_seed, &newer],
            [&newer, &older, &other_seed],
            [&newer, &other_seed, &older],
            [&other_seed, &older, &newer],
            [&other_seed, &newer, &older],
        ];
        for order in orders {
            let file: Vec<Entry> = order.into_iter().cloned().collect();
            let what = file.iter().map(|e| e.updated_at.to_string()).collect::<Vec<_>>().join(", ");
            let (merged, report) = import_asking_nothing(&empty, &file, NOW);
            assert_eq!(report, MergeReport { added: 2, updated: 0, skipped: 1 }, "in the order {what}");

            // Which of the two that come in keeps the id is the file's
            // order: the secret of its first entry with that id — also
            // where that first entry is the older copy, which is itself
            // skipped.
            let (with_the_id, with_a_new_one) = if file[0].secret == newer.secret { (&newer, &other_seed) } else { (&other_seed, &newer) };
            let mut expected = vec![with_the_id.clone(), Entry { id: the_id_after(id), ..with_a_new_one.clone() }];
            // (They come in in the file's order.)
            let position = |e: &Entry| file.iter().position(|in_the_file| in_the_file.secret == e.secret && in_the_file.updated_at == e.updated_at);
            expected.sort_by_key(position);
            assert_eq!(merged.entries, expected, "in the order {what}");
        }

        // Exact twins under one id are one entry: the first stands.
        let (merged, report) = import_asking_nothing(&empty, &[older.clone(), older.clone(), other_seed.clone(), other_seed.clone()], NOW);
        assert_eq!(report, MergeReport { added: 2, updated: 0, skipped: 2 });
        assert_eq!(merged.entries, vec![older, Entry { id: the_id_after(id), ..other_seed }]);
    }

    #[test]
    fn where_the_vault_has_the_id_the_files_entry_with_its_secret_is_that_entry_and_the_others_are_other_entries() {
        use ConflictChoice::{KeepBoth, KeepExisting, UseIncoming};
        let id = Uuid::from_u128(0x700);
        let here = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 100);
        let vault = vault_of(vec![here.clone()]);
        // The file has that id three times: for another account — first
        // in the file, and the one changed last; for the vault's own entry,
        // with a note the vault's has not got; and for a third account.
        let bob = entry(id, "Other", "bob", "KRSXG5CTMVRXEZLU", 900);
        let noted = Entry { note: Some("from the file".to_string()), updated_at: 50, ..here.clone() };
        let carol = entry(id, "Third", "carol", "MZXW6YTBOI", 7);
        let prepared = prepare_import(&vault, vec![bob.clone(), noted.clone(), carol.clone()]);

        // The vault's entry says which of them is the same entry: the one
        // with its secret, wherever it is in the file and whatever the
        // dates. That one is asked about, by what it offers.
        assert_eq!(prepared.forecast(), ImportForecast { added: 2, skipped: 0 });
        let [question] = prepared.conflicts() else { panic!("one question: {:?}", prepared.conflicts()) };
        assert_eq!((question.existing_id, &question.differs), (id, &vec![Setting::Note]));
        assert_eq!(prepared.incoming_of(question), &noted);

        // The other two are other entries. They come in whatever is
        // answered, under new ids, and the vault's entry keeps its id and
        // its secret.
        let next = |n: u128| Uuid::from_u128(id.as_u128() + n);
        for choice in [KeepExisting, UseIncoming, KeepBoth] {
            let (merged, report) = prepared.apply(&vault, &[choice], NOW).unwrap();
            let came_in: Vec<(&str, Uuid)> = merged.entries[1..].iter().map(|e| (e.account.as_str(), e.id)).collect();
            let (first, counts, expected): (Entry, MergeReport, Vec<(&str, Uuid)>) = match choice {
                KeepExisting => (here.clone(), MergeReport { added: 2, updated: 0, skipped: 1 }, vec![("bob", next(1)), ("carol", next(2))]),
                UseIncoming => (
                    Entry { note: noted.note.clone(), updated_at: NOW, ..here.clone() },
                    MergeReport { added: 2, updated: 1, skipped: 0 },
                    vec![("bob", next(1)), ("carol", next(2))],
                ),
                // The file's copy of the vault's entry comes in beside it,
                // in its place in the file, under a new id like the rest.
                KeepBoth => (here.clone(), MergeReport { added: 3, updated: 0, skipped: 0 }, vec![("bob", next(1)), ("alice", next(2)), ("carol", next(3))]),
            };
            assert_eq!((&merged.entries[0], report, came_in), (&first, counts, expected), "{choice:?}");
        }

        // The vault's entry is in the file — by its id and its secret —
        // although the first entry of the file with that id is another
        // account, and although the file's copy of it is not the vault's
        // version: it has a note the vault's has not got, and is asked
        // about. Being in the file by its id and secret is what keeps the
        // vault's entry from being measured against — not "the file holds
        // its version", which here it does not. So the file's other entry
        // of its account, with eight digits, is the file's other account
        // of that name, and comes in without a question.
        let eight = twin(&here, |e| e.digits = 8);
        let prepared = prepare_import(&vault, vec![bob.clone(), noted.clone(), eight.clone()]);
        assert_eq!(
            prepared.conflicts().iter().map(|c| (c.existing_id, c.differs.clone())).collect::<Vec<_>>(),
            [(id, vec![Setting::Note])],
            "one question, about the copy of the vault's own entry — none about the eight-digit one"
        );
        assert_eq!(prepared.forecast(), ImportForecast { added: 2, skipped: 0 });
        let (merged, report) = prepared.apply(&vault, &[KeepExisting], NOW).unwrap();
        assert_eq!(report, MergeReport { added: 2, updated: 0, skipped: 1 });
        assert_eq!(merged.entries, vec![here.clone(), Entry { id: next(1), ..bob.clone() }, eight.clone()]);
        // (With the file holding the vault's entry exactly as the vault
        // has it, the same: that copy is skipped, and nothing is asked.)
        let (merged, report) = import_asking_nothing(&vault, &[bob.clone(), here.clone(), eight.clone()], NOW);
        assert_eq!(report, MergeReport { added: 2, updated: 0, skipped: 1 });
        assert_eq!(merged.entries, vec![here.clone(), Entry { id: next(1), ..bob.clone() }, eight.clone()]);

        // Where the file has that id for other secrets only, the vault's
        // entry is not in the file: the eight-digit one is measured
        // against it, and asked about.
        let prepared = prepare_import(&vault, vec![bob, carol, eight]);
        assert_eq!(prepared.conflicts().iter().map(|c| (c.existing_id, c.differs.clone())).collect::<Vec<_>>(), [(id, vec![Setting::Digits])]);
        assert_eq!(prepared.forecast(), ImportForecast { added: 2, skipped: 0 });
    }

    #[test]
    fn where_the_id_was_deleted_here_the_first_of_the_files_entries_with_it_is_the_one_that_comes_back() {
        // A tombstone has no secret, so it cannot say which of the file's
        // entries under its id was the one deleted: the file's order does.
        let id = Uuid::from_u128(0x700);
        let alice = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 5);
        let bob = entry(id, "Other", "bob", "KRSXG5CTMVRXEZLU", 6);
        let mut deleted = vault_of(Vec::new());
        deleted.tombstones.push(Tombstone { id, deleted_at: 500 });

        for (first, second) in [(&alice, &bob), (&bob, &alice)] {
            let file = [first.clone(), second.clone()];
            let (merged, report) = import_asking_nothing(&deleted, &file, NOW);
            assert_eq!(report, MergeReport { added: 2, updated: 0, skipped: 0 });
            // The first is restored — changed here, now. The second is
            // new: it keeps its own dates, under a new id.
            assert_eq!(merged.entries, vec![Entry { updated_at: NOW, ..first.clone() }, Entry { id: the_id_after(id), ..second.clone() }]);
            assert!(merged.tombstones.is_empty());
            assert_eq!(import_asking_nothing(&merged, &file, NOW), (merged.clone(), skipped(2)));
        }

        // An entry that has not got the id never comes in under it — also
        // where the one that has it does not come in. Here the vault has
        // `alice` again, added back by hand: the file's is skipped, the id
        // stays deleted, and `bob` comes in under a new one all the same.
        let back_by_hand = twin(&alice, |_| {});
        let mut vault = vault_of(vec![back_by_hand.clone()]);
        vault.tombstones.push(Tombstone { id, deleted_at: 500 });
        let (merged, report) = import_asking_nothing(&vault, &[alice, bob.clone()], NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 1 });
        assert_eq!(merged.entries, vec![back_by_hand, Entry { id: the_id_after(id), ..bob }]);
        assert_eq!(merged.tombstones, vault.tombstones);
    }

    #[test]
    fn an_entry_whose_id_is_another_entrys_in_the_file_goes_by_its_account_like_any_other() {
        use ConflictChoice::{KeepBoth, KeepExisting, UseIncoming};
        // The vault has `bob`. The file has an id twice: for `alice`,
        // first, and for an entry of `bob`'s account.
        let id = Uuid::from_u128(0x700);
        let bob_here = entry(Uuid::from_u128(0x900), "Other", "bob", "KRSXG5CTMVRXEZLU", 100);
        let vault = vault_of(vec![bob_here.clone()]);
        let alice = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 5);
        let bobs = |change: fn(&mut Entry)| {
            let mut e = Entry { id, updated_at: 3, ..bob_here.clone() };
            change(&mut e);
            e
        };

        // With nothing the vault's has not got, it is skipped without a
        // question, as an entry under any other id would be.
        let (merged, report) = import_asking_nothing(&vault, &[alice.clone(), bobs(|_| {})], NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 1 });
        assert_eq!(merged.entries, vec![bob_here.clone(), alice.clone()]);

        // With eight digits it is asked about, against the vault's entry
        // of its account — and the question is about that entry of the
        // file, not about the one that has the id.
        let eight = bobs(|e| e.digits = 8);
        let prepared = prepare_import(&vault, vec![alice.clone(), eight.clone()]);
        assert_eq!(prepared.forecast(), ImportForecast { added: 1, skipped: 0 });
        let [question] = prepared.conflicts() else { panic!("one question: {:?}", prepared.conflicts()) };
        assert_eq!((question.existing_id, &question.differs), (bob_here.id, &vec![Setting::Digits]));
        assert_eq!(prepared.incoming_of(question), &eight);
        for choice in [KeepExisting, UseIncoming, KeepBoth] {
            let (merged, report) = prepared.apply(&vault, &[choice], NOW).unwrap();
            let expected = match choice {
                KeepExisting => (vec![bob_here.clone(), alice.clone()], MergeReport { added: 1, updated: 0, skipped: 1 }),
                UseIncoming => (
                    vec![Entry { digits: 8, updated_at: NOW, ..bob_here.clone() }, alice.clone()],
                    MergeReport { added: 1, updated: 1, skipped: 0 },
                ),
                // Kept beside the vault's: under a new id, not under the
                // one `alice` has.
                KeepBoth => (
                    vec![bob_here.clone(), alice.clone(), Entry { id: the_id_after(id), ..eight.clone() }],
                    MergeReport { added: 2, updated: 0, skipped: 0 },
                ),
            };
            assert_eq!((merged.entries, report), expected, "{choice:?}");
        }

        // And it is an entry of the file like any other: holding the
        // vault's version of `bob`, it makes the file's eight-digit `bob`
        // — under an id of its own — the file's other account of that
        // name, which comes in without a question. (Until 2026-12-13 an
        // entry under an id the file had used for something newer was not
        // considered at all, and the eight-digit one was asked about.)
        let eight_elsewhere = twin(&bob_here, |e| e.digits = 8);
        let (merged, report) = import_asking_nothing(&vault, &[alice.clone(), bobs(|_| {}), eight_elsewhere.clone()], NOW);
        assert_eq!(report, MergeReport { added: 2, updated: 0, skipped: 1 });
        assert_eq!(merged.entries, vec![bob_here, alice, eight_elsewhere]);
    }

    #[test]
    fn the_ids_given_to_entries_that_share_one_are_ids_nothing_uses() {
        // The file uses 100 for three accounts and 103 for two, and 104
        // for one. In the vault 101 is live and 102 was deleted.
        let id = |n: u128| Uuid::from_u128(n);
        let theirs = |n: u128, secret: &str| entry(id(n), "Elsewhere", &format!("{secret} under {n}"), secret, 9);
        let mut vault = vault_of(vec![entry(id(101), "Here", "here", "GEZDGNBVGY3TQOJQ", 100)]);
        vault.tombstones.push(Tombstone { id: id(102), deleted_at: 50 });
        let file = [
            theirs(100, "JBSWY3DPEHPK3PXP"),
            theirs(100, "KRSXG5CTMVRXEZLU"),
            theirs(100, "MZXW6YTBOI"),
            theirs(103, "JBSWY3DPEHPK3PXP"),
            theirs(103, "KRSXG5CTMVRXEZLU"),
            theirs(104, "ONSWG4TFOQ"),
        ];

        let (merged, report) = import_asking_nothing(&vault, &file, NOW);
        assert_eq!(report, MergeReport { added: 6, updated: 0, skipped: 0 });
        let came_in_as: Vec<u128> = merged.entries[1..].iter().map(|e| e.id.as_u128()).collect();
        assert_eq!(
            came_in_as,
            [
                // The first under 100 keeps it.
                100,
                // Counted up from 100: 101 is live, 102 is deleted here,
                // 103 and 104 are the file's — however many of its entries
                // have them — so 105, and then 106.
                105,
                106,
                // The first under 103 keeps it; the second is counted on
                // from the last one given: 107.
                103,
                107,
                104,
            ]
        );
        // Each came in whole but for that.
        for (in_the_vault, in_the_file) in merged.entries[1..].iter().zip(&file) {
            assert_eq!(in_the_vault, &Entry { id: in_the_vault.id, ..in_the_file.clone() });
        }
        assert_eq!((&merged.entries[0], &merged.tombstones), (&vault.entries[0], &vault.tombstones));
    }

    #[test]
    fn whether_an_entry_gets_a_new_id_never_depends_on_an_answer_and_which_one_it_gets_can() {
        use ConflictChoice::{KeepBoth, KeepExisting, UseIncoming};
        // New ids are counted on from the first entry that needs one, not
        // drawn at random. So the id an entry is given depends on which
        // entries needed one before it — and "keep both" for an entry
        // found by its id needs one. The vault has `alice` under 0x700;
        // the file has, under 0x700, `alice` with a note the vault's has
        // not got, and then `carol`, with another secret.
        let id = Uuid::from_u128(0x700);
        let alice = entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 100);
        let vault = vault_of(vec![alice.clone()]);
        let noted = Entry { note: Some("from the file".to_string()), ..alice.clone() };
        let carol = entry(id, "Third", "carol", "MZXW6YTBOI", 7);
        let prepared = prepare_import(&vault, vec![noted, carol]);
        assert_eq!(prepared.conflicts().len(), 1);

        let carols_id = |choice: ConflictChoice| {
            let (merged, _) = prepared.apply(&vault, &[choice], NOW).unwrap();
            // Whatever is answered, `carol` comes in, and not under the id
            // she shares: that much no answer changes.
            let carol = merged.entries.iter().find(|e| e.account == "carol").expect("carol comes in");
            assert_ne!(carol.id, id, "{choice:?}");
            carol.id.as_u128()
        };
        // Which id she gets does change: the first after 0x700 — unless
        // the file's `alice` was kept beside the vault's, and took it.
        assert_eq!([KeepExisting, UseIncoming, KeepBoth].map(carols_id), [0x701, 0x701, 0x702]);
        // (Two phones importing this file with different answers would
        // have `carol` under two ids, and 0x701 on two accounts. Nothing
        // goes by an id across devices today; `FORMAT.md` §10 notes it for
        // the day something does.)
    }

    /// A secret that no other number gives: eight Base32 letters.
    fn secret_number(n: usize) -> String {
        (0..8).map(|place| b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(n >> (5 * place)) & 31] as char).collect()
    }

    #[test]
    fn a_file_whose_entries_all_have_one_id_is_still_so_much_work_an_entry() {
        // The most an import takes is 5,000 entries, and a file from
        // elsewhere can give every one of them the same id. Which of the
        // copies under an id is considered, and which entry has the id,
        // are each one lookup (`merge_state::Copies`) — not a walk over
        // the entries with that id, which would make this import
        // quadratic. Two shapes, each into an empty vault and into one
        // where that id is live: twice the entries, twice the work.
        let id = Uuid::from_u128(0x9000);
        let under_the_id = |n: usize, secret: String, updated_at: i64| entry(id, "Example", &format!("account {n}"), &secret, updated_at);
        let vaults = |live: bool| {
            // Live with the secret of the file's third entry: not the
            // first in the file, and not the newest.
            let here = entry(id, "Example", "here", &secret_number(2), 100);
            VaultContents::with_entries(Uuid::from_u128(7), if live { vec![here] } else { Vec::new() })
        };
        let slack = 8;

        // Every entry with a secret of its own: every one is another
        // account, and every one comes in — all but one under a new id.
        let all_different = |size: usize, live: bool| {
            let vault = vaults(live);
            let import: Vec<Entry> = (0..size).map(|n| under_the_id(n, secret_number(n), (n % 7) as i64)).collect();

            let (prepared, steps_to_prepare, compared) = work_done_by(|| prepare_import(&vault, import.clone()));
            assert_eq!(compared, 0, "{size} entries");
            assert_eq!(prepared.conflicts().iter().map(|c| c.differs.clone()).collect::<Vec<_>>(), if live { vec![vec![Setting::Account]] } else { Vec::new() });
            assert_eq!(prepared.forecast(), ImportForecast { added: size - usize::from(live), skipped: 0 }, "{size} entries");
            let choices = vec![ConflictChoice::KeepExisting; prepared.conflicts().len()];
            let ((merged, report), steps_to_apply, compared) = work_done_by(|| prepared.apply(&vault, &choices, 1_000).unwrap());
            assert_eq!(compared, 0, "{size} entries");
            assert_eq!(report, MergeReport { added: size - usize::from(live), updated: 0, skipped: usize::from(live) }, "{size} entries");

            // No secret of the file is missing, and every id means one
            // thing.
            let secrets: HashSet<&str> = merged.entries.iter().map(|e| e.secret.expose().as_str()).collect();
            assert!(import.iter().all(|e| secrets.contains(e.secret.expose().as_str())), "{size} entries");
            assert_eq!(secrets.len(), size);
            assert_eq!(ids_of(&merged).into_iter().collect::<HashSet<_>>().len(), size);
            // The id is on the entry that has it: the vault's own, or the
            // first of the file's.
            let with_the_id = merged.entries.iter().find(|e| e.id == id).unwrap();
            assert_eq!(with_the_id.account, if live { "here" } else { "account 0" });

            // At most five steps to prepare each entry (it is read as one
            // of the copies under its id; it is noted as one of the
            // file's; its id is looked up; it is set beside the vault's,
            // if it is the same entry; its account is looked up) and three
            // to carry it out (its id is known as one in use; it is given
            // a new one; it is added).
            assert!(steps_to_prepare <= vault.entries.len() + 5 * size, "{size} entries: {steps_to_prepare} steps");
            assert!(steps_to_apply <= 2 * vault.entries.len() + 3 * size + slack, "{size} entries: {steps_to_apply} steps");
            steps_to_prepare + steps_to_apply
        };
        for live in [false, true] {
            let (small, double, fourfold) = (all_different(1_250, live), all_different(2_500, live), all_different(5_000, live));
            assert!(small >= 5 * 1_250, "{small} steps for 1,250 entries: it did the work");
            assert!(double <= 2 * small + slack, "{small} steps for 1,250 entries, {double} for 2,500");
            assert!(fourfold <= 4 * small + slack, "{small} steps for 1,250 entries, {fourfold} for 5,000");
        }

        // Every entry with the same secret: one entry, held that many
        // times. The newest is considered — somewhere in the middle — and
        // each of the others costs the one step of being read.
        let all_the_same = |size: usize, live: bool| {
            let vault = vaults(live);
            let newest = size / 2;
            let import: Vec<Entry> =
                (0..size).map(|n| under_the_id(n, secret_number(2), if n == newest { 9 } else { (n % 7) as i64 })).collect();

            let (prepared, steps_to_prepare, compared) = work_done_by(|| prepare_import(&vault, import.clone()));
            assert_eq!(compared, 0, "{size} entries");
            assert_eq!(prepared.forecast(), ImportForecast { added: usize::from(!live), skipped: size - 1 }, "{size} entries");
            // Where the id is live, that one is the vault's entry under
            // another name, and is asked about.
            assert_eq!(prepared.conflicts().len(), usize::from(live), "{size} entries");
            assert!(prepared.conflicts().iter().all(|c| prepared.incoming_of(c) == &import[newest]));
            let choices = vec![ConflictChoice::KeepBoth; prepared.conflicts().len()];
            let ((merged, report), steps_to_apply, compared) = work_done_by(|| prepared.apply(&vault, &choices, 1_000).unwrap());
            assert_eq!(compared, 0, "{size} entries");
            assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: size - 1 }, "{size} entries");
            assert_eq!(merged.entries.last().map(|e| e.account.as_str()), Some(format!("account {newest}").as_str()));

            assert!(steps_to_prepare <= vault.entries.len() + size + 4, "{size} entries: {steps_to_prepare} steps");
            assert!(steps_to_apply <= 2 * vault.entries.len() + size + slack, "{size} entries: {steps_to_apply} steps");
            steps_to_prepare + steps_to_apply
        };
        for live in [false, true] {
            let (small, double, fourfold) = (all_the_same(1_250, live), all_the_same(2_500, live), all_the_same(5_000, live));
            assert!(small >= 1_250, "{small} steps for 1,250 entries: it did the work");
            assert!(double <= 2 * small + slack, "{small} steps for 1,250 entries, {double} for 2,500");
            assert!(fourfold <= 4 * small + slack, "{small} steps for 1,250 entries, {fourfold} for 5,000");
        }

        // And what it did is what the rules say, worked out the long way
        // (at a size the long way can be walked).
        for live in [false, true] {
            let vault = vaults(live);
            for import in [
                (0..300).map(|n| under_the_id(n, secret_number(n), (n % 7) as i64)).collect::<Vec<Entry>>(),
                (0..300).map(|n| under_the_id(n, secret_number(2), (n % 7) as i64)).collect(),
                (0..300).map(|n| under_the_id(n, secret_number(n % 9), (n % 7) as i64)).collect(),
            ] {
                let prepared = prepare_import(&vault, import.clone());
                let choices = choices_in_turn(prepared.conflicts().len());
                let done = prepared.apply(&vault, &choices, 1_000).unwrap();
                let (scanned, scanned_report, asked_about) = import_by_scanning(&vault, &import, &choices, 1_000);
                assert_eq!(done, (scanned, scanned_report));
                assert_eq!(prepared.conflicts().iter().map(|c| c.existing_id).collect::<Vec<_>>(), asked_about);
            }
        }
    }

    #[test]
    fn an_import_of_a_file_that_repeats_its_ids_comes_out_the_same_every_time() {
        // Nothing in it is random, and nothing goes by the order a table
        // happens to hand its keys out in (every table an import builds
        // is hashed with a key of its own): the same file into the same
        // vault is the same import, every time.
        let id = |n: usize| Uuid::from_u128(0x40 + n as u128);
        let vault = {
            let mut vault = VaultContents::with_entries(
                Uuid::from_u128(7),
                (0..6).map(|n| entry(id(n), "Example", &format!("account {n}"), &secret_number(n), 100)).collect(),
            );
            vault.tombstones = (6..9).map(|n| Tombstone { id: id(n), deleted_at: 50 }).collect();
            vault
        };
        // Twelve ids — live here, deleted here, new — each used for five
        // entries: three secrets, two of them twice over.
        let file: Vec<Entry> = (0..60)
            .map(|n| Entry { digits: 6 + (n % 3) as u32, ..entry(id(n % 12), "Example", &format!("account {}", n % 12), &secret_number((n / 12) % 3 + n % 12), (n % 5) as i64) })
            .collect();

        let import = || {
            let prepared = prepare_import(&vault, file.clone());
            let choices = choices_in_turn(prepared.conflicts().len());
            let asked: Vec<(Uuid, Entry)> = prepared.conflicts().iter().map(|c| (c.existing_id, prepared.incoming_of(c).clone())).collect();
            (asked, prepared.forecast(), prepared.apply(&vault, &choices, NOW).unwrap())
        };
        let first = import();
        let (asked, _, (merged, report)) = &first;
        assert!(!asked.is_empty() && report.added > 0 && report.updated > 0 && report.skipped > 0, "{report:?}");
        // Every secret the file holds is in the vault, and every id means
        // one thing.
        let secrets: HashSet<&str> = merged.entries.iter().map(|e| e.secret.expose().as_str()).collect();
        assert!(file.iter().all(|e| secrets.contains(e.secret.expose().as_str())));
        assert_eq!(ids_of(merged).into_iter().collect::<HashSet<_>>().len(), merged.entries.len());
        for _ in 0..25 {
            assert_eq!(import(), first);
        }
        let choices = choices_in_turn(asked.len());
        let (scanned, scanned_report, asked_about) = import_by_scanning(&vault, &file, &choices, NOW);
        assert_eq!((merged, report), (&scanned, &scanned_report));
        assert_eq!(asked.iter().map(|(id, _)| *id).collect::<Vec<_>>(), asked_about);
    }

    #[test]
    fn another_apps_file_imported_again_asks_about_what_was_changed_in_the_vault_since_and_adds_an_account_renamed_there() {
        // Rule 4's "imported a second time, adds nothing and asks nothing"
        // holds while the vault's entries still have what the file's
        // offer. Three things that happen to the vault in between end
        // that, and this is what the import does then.
        let in_the_file = Entry {
            note: Some("from the other app".to_string()),
            ..entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 100)
        };
        // Every reading of another app's file gives its entries new ids.
        let read_again = || twin(&in_the_file, |_| {});
        let (vault, report) = import_asking_nothing(&vault_of(Vec::new()), &[read_again()], NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        let skipped_one = MergeReport { added: 0, updated: 0, skipped: 1 };
        assert_eq!(import_asking_nothing(&vault, &[read_again()], NOW), (vault.clone(), skipped_one));

        // The note is rewritten in the vault, or cleared: the file's note
        // is then one the vault's entry has not got, and it is asked about
        // — on every import of that file, for as long as the answer is to
        // keep the vault's.
        for changed_to in [Some("rewritten on the phone".to_string()), None] {
            let mut edited = vault.clone();
            edited.entries[0].note = changed_to.clone();
            for _ in 0..2 {
                let again = read_again();
                let prepared = prepare_import(&edited, vec![again.clone()]);
                assert_eq!(prepared.conflicts().len(), 1, "{changed_to:?}");
                assert_eq!(prepared.conflicts()[0].differs, [Setting::Note], "{changed_to:?}");
                let (kept, report) = prepared.apply(&edited, &[ConflictChoice::KeepExisting], NOW).unwrap();
                assert_eq!((&kept, report), (&edited, skipped_one), "{changed_to:?}");
            }
            // "Use the file's" puts the file's note back, and then the
            // file has nothing the vault's entry lacks.
            let (taken, _) = import_choosing(&edited, &[read_again()], &[ConflictChoice::UseIncoming], NOW);
            assert_eq!(taken.entries[0].note, in_the_file.note, "{changed_to:?}");
            assert_eq!(import_asking_nothing(&taken, &[read_again()], NOW), (taken.clone(), skipped_one));
        }

        // A setting of the vault's entry is changed by a later import —
        // another file has the account with eight digits, and "use the
        // file's" is chosen. The first file then offers six digits again,
        // which the vault's entry no longer has: it is asked about.
        let eight = twin(&in_the_file, |e| e.digits = 8);
        let (changed, _) = import_choosing(&vault, &[eight], &[ConflictChoice::UseIncoming], NOW);
        assert_eq!(changed.entries[0].digits, 8);
        let prepared = prepare_import(&changed, vec![read_again()]);
        assert_eq!(prepared.conflicts().iter().map(|c| c.differs.clone()).collect::<Vec<_>>(), [vec![Setting::Digits]]);

        // The account is renamed in the vault: the file's entry is no
        // longer that account — the same secret and issuer, another
        // account name — and comes in as a new one, without a question.
        // The vault then has it twice.
        let mut renamed = vault.clone();
        renamed.entries[0].account = "alice (work)".to_string();
        let again = read_again();
        let (merged, report) = import_asking_nothing(&renamed, std::slice::from_ref(&again), NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(merged.entries, vec![renamed.entries[0].clone(), again]);
        // (Once: the one that came in is the file's own, the next time.)
        assert_eq!(import_asking_nothing(&merged, &[read_again()], NOW), (merged.clone(), skipped_one));
    }

    #[test]
    fn an_import_is_not_carried_out_with_the_wrong_number_of_answers_or_against_another_vault() {
        let (vault, in_the_file) = a_vault_and_the_files_entry_of_one_of_its_accounts();
        let new_here = entry(Uuid::new_v4(), "New", "erin", "ONSWG4TFOQ", 5);
        let prepared = prepare_import(&vault, vec![new_here, in_the_file]);
        assert_eq!(prepared.conflicts().len(), 1);
        assert_eq!(prepared.forecast(), ImportForecast { added: 1, skipped: 0 });
        let keep = ConflictChoice::KeepExisting;

        // One answer for each question: no fewer, no more.
        assert_eq!(prepared.apply(&vault, &[], NOW), Err(ImportError::WrongChoiceCount { expected: 1, got: 0 }));
        assert_eq!(
            prepared.apply(&vault, &[keep, keep], NOW),
            Err(ImportError::WrongChoiceCount { expected: 1, got: 2 })
        );

        // The vault it was prepared against, and no other: what the import
        // decided is about entries at particular places in it.
        type Change = Box<dyn Fn(&mut VaultContents)>;
        let changed_in: Vec<(&str, Change)> = vec![
            ("an entry removed", Box::new(|v| { v.entries.remove(2); })),
            ("an entry added", Box::new(|v| v.entries.push(entry(Uuid::new_v4(), "New", "dave", "ONSWG4TFOQ", 1)))),
            ("the entry asked about moved", Box::new(|v| v.entries.swap(1, 2))),
            ("the entry asked about is another", Box::new(|v| v.entries[1].id = Uuid::new_v4())),
            ("an entry deleted", Box::new(|v| v.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 9 }))),
            ("a marker gone", Box::new(|v| v.tombstones.clear())),
        ];
        for (what, change) in changed_in {
            let mut another = vault.clone();
            change(&mut another);
            assert_eq!(prepared.apply(&another, &[keep], NOW), Err(ImportError::VaultChanged), "{what}");
        }

        // A refusal used nothing up: the same import is still carried out,
        // against the vault it was read against.
        let (merged, report) = prepared.apply(&vault, &[ConflictChoice::KeepBoth], NOW).unwrap();
        assert_eq!(report, MergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(merged.entries.len(), 5);

        // What the check does not see — which is why the caller has to
        // guarantee the vault, and `ffi` ends a waiting import at every
        // change: an entry changed where it stands, and entries the
        // import does not name changing places. Both pass, and the import
        // is carried out as it was decided against the vault that was.
        type Unseen = Box<dyn Fn(&mut VaultContents)>;
        let unseen: Vec<(&str, Unseen)> = vec![
            ("the entry asked about given eight digits", Box::new(|v| v.entries[1].digits = 8)),
            ("the entry asked about renamed", Box::new(|v| v.entries[1].account = "someone else".to_string())),
            ("two entries not asked about swapped", Box::new(|v| v.entries.swap(0, 2))),
        ];
        for (what, change) in unseen {
            let mut another = vault.clone();
            change(&mut another);
            assert!(prepared.apply(&another, &[keep], NOW).is_ok(), "{what}");
        }

        // Neither error says anything of an entry.
        for error in [ImportError::WrongChoiceCount { expected: 1, got: 2 }, ImportError::VaultChanged] {
            let text = error.to_string();
            assert!(!text.contains("alice") && !text.contains("JBSWY3DP"), "{text}");
        }
    }

    #[test]
    fn a_prepared_import_holds_the_files_seeds_and_wipes_them_where_they_are() {
        let (vault, in_the_file) = a_vault_and_the_files_entry_of_one_of_its_accounts();
        let new = entry(Uuid::new_v4(), "New", "dave", "ONSWG4TFOQ", 1);
        let mut prepared = prepare_import(&vault, vec![in_the_file, new]);

        // Held in the type that overwrites itself when dropped, and not
        // shown.
        let _: &SecretString = &prepared.entries()[0].secret;
        let printed = format!("{prepared:?}");
        assert!(printed.contains("secret: Secret(..)") && !printed.contains("JBSWY3DP") && !printed.contains("ONSWG4TFOQ"), "{printed}");

        // Where each seed is: the address and capacity of its text.
        let seeds: Vec<(usize, usize)> = prepared
            .entries()
            .iter()
            .map(|e| (e.secret.expose().as_ptr() as usize, e.secret.expose().capacity()))
            .collect();
        assert!(prepared.entries().iter().all(|e| !e.secret.expose().is_empty()));

        prepared.wipe_secrets();

        for (entry, (address, capacity)) in prepared.entries().iter().zip(&seeds) {
            assert!(entry.secret.expose().is_empty(), "a seed was not emptied");
            assert_eq!(entry.secret.expose().as_ptr() as usize, *address, "a seed's text has moved");
            // SAFETY: `address` and `capacity` are those of the `String`
            // this live entry still owns (checked just above), and
            // `zeroize` has written a zero to every one of its `capacity`
            // bytes, so all of them are initialized.
            let buffer = unsafe { std::slice::from_raw_parts(*address as *const u8, *capacity) };
            assert!(buffer.iter().all(|byte| *byte == 0), "a seed was not overwritten: {buffer:?}");
        }
        // Names are not seeds, and it is still a value: wiping it again, or
        // dropping it, is nothing.
        assert_eq!(prepared.entries()[1].account, "dave");
        prepared.wipe_secrets();
    }

    // ---- find_duplicate (FR-AC-6), independent of an import ---------------

    #[test]
    fn find_duplicate_true_positive_same_secret_issuer_account() {
        let existing = vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)];
        let found = find_duplicate(&existing, "SECRETAAAA", Some("Example"), "alice@example.com");
        assert_eq!(found, Some(&existing[0]));
    }

    #[test]
    fn find_duplicate_near_miss_same_issuer_account_different_secret_is_not_a_duplicate() {
        let existing = vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)];
        let found = find_duplicate(&existing, "SECRETDIFFERENT", Some("Example"), "alice@example.com");
        assert_eq!(found, None, "a different secret must never count as the same account");
    }

    #[test]
    fn find_duplicate_no_match_at_all() {
        let existing = vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)];
        let found = find_duplicate(&existing, "SECRETBBBB", Some("Other"), "bob@example.com");
        assert_eq!(found, None);
    }

    #[test]
    fn merge_report_counts_across_a_mixed_batch() {
        let keep_id = Uuid::new_v4();
        let update_id = Uuid::new_v4();
        let deleted_id = Uuid::new_v4();
        let mut existing = vault_of(vec![
            entry(keep_id, "Keep", "keep@example.com", "SECRETKEEP0", 500),
            entry(update_id, "Update", "update@example.com", "SECRETUPD00", 100),
        ]);
        existing.tombstones.push(Tombstone { id: deleted_id, deleted_at: 700 });

        // The file's copy of an entry here, with a note the vault's has
        // not got: asked about, and edited by the answer.
        let mut noted = existing.entries[1].clone();
        noted.updated_at = 999;
        noted.note = Some("updated".to_string());

        // The file's copy of another, with nothing the vault's has not
        // got: skipped.
        let copy_of_keep = Entry { updated_at: 1, favorite: true, ..existing.entries[0].clone() };

        let brand_new = entry(Uuid::new_v4(), "New", "new@example.com", "SECRETNEW00", 1);
        let restored = entry(deleted_id, "Back", "back@example.com", "SECRETBACK0", 2);

        let (merged, report) = import_choosing(
            &existing,
            &[noted.clone(), copy_of_keep, brand_new.clone(), restored],
            &[ConflictChoice::UseIncoming],
            NOW,
        );

        assert_eq!(report, MergeReport { added: 2, updated: 1, skipped: 1 });
        assert!(merged.entries.contains(&Entry { note: noted.note.clone(), updated_at: NOW, ..existing.entries[1].clone() }));
        assert!(merged.entries.contains(&brand_new));
        assert!(merged.entries.contains(&existing.entries[0]));
        assert!(merged.entries.iter().any(|e| e.id == deleted_id && e.account == "back@example.com"));
        assert_eq!(merged.entries.len(), 4);
        assert!(merged.tombstones.is_empty());
    }

    // ---- Limits on what an import will read (FORMAT.md §10, 2026-12-11) --

    /// Argon2id parameters that make a test export cheap to build and open.
    /// Not what any real export is written with.
    const FAST: crypto::Argon2Params = crypto::Argon2Params { m_kib: 8, t_cost: 1, p_cost: 1 };

    const PASSPHRASE: &str = "correct horse battery staple";

    /// A real export of `entries` under [`PASSPHRASE`] whose slot records
    /// `params` instead of the standard ones `seal_vault_for_export` always
    /// writes — what a later version with stronger parameters, or any other
    /// writer of this format, could produce.
    fn export_with_params(entries: &[Entry], params: crypto::Argon2Params) -> Vec<u8> {
        seal_export(&VaultContents::with_entries(Uuid::new_v4(), entries.to_vec()), PASSPHRASE, params).unwrap()
    }

    /// The file the 2026-12-11 review reproduced with: a well-formed
    /// passphrase slot that merely *claims* `m_kib`/`t`/`p`, over a garbage
    /// salt and wrapped key. Building it needs no secret and no derivation,
    /// which is the point — anyone can make one.
    fn export_claiming(m_kib: u64, t: u64, p: u64) -> Vec<u8> {
        let mut fields = BTreeMap::new();
        fields.insert("kdf".to_string(), JsonValue::from("argon2id"));
        fields.insert("m_kib".to_string(), JsonValue::from(m_kib));
        fields.insert("t".to_string(), JsonValue::from(t));
        fields.insert("p".to_string(), JsonValue::from(p));
        fields.insert("salt".to_string(), JsonValue::from(BASE64.encode([0u8; crypto::SALT_LEN])));
        fields.insert("wrapped_key".to_string(), JsonValue::from(BASE64.encode([0u8; 72])));
        let slot = Slot { slot_type: "passphrase".to_string(), fields };
        let key = crypto::VaultKey::from_bytes([1u8; crypto::KEY_LEN]);
        seal_raw_bytes(br#"{"schema":1,"entries":[]}"#, &key, vec![slot], &[])
    }

    fn many_entries(count: usize) -> Vec<Entry> {
        (0..count)
            .map(|i| entry(Uuid::new_v4(), "Example", &format!("user{i}@example.com"), "JBSWY3DPEHPK3PXP", 100))
            .collect()
    }

    /// `bytes` followed by spaces up to `len` — still the same JSON document.
    fn padded_to(mut bytes: Vec<u8>, len: usize) -> Vec<u8> {
        assert!(bytes.len() <= len);
        bytes.resize(len, b' ');
        bytes
    }

    #[test]
    fn the_import_limits_are_the_ones_that_were_decided() {
        assert_eq!(MAX_IMPORT_BYTES, 8_388_608, "8 MiB");
        assert_eq!(MAX_IMPORT_ENTRIES, 5_000);
    }

    #[test]
    fn an_export_of_exactly_the_size_limit_opens_and_one_byte_more_is_refused() {
        let entries = many_entries(3);
        let export = export_with_params(&entries, FAST);

        let at_the_limit = padded_to(export.clone(), MAX_IMPORT_BYTES);
        assert_eq!(import_entries(&at_the_limit, PASSPHRASE).unwrap(), entries);

        let one_over = padded_to(export, MAX_IMPORT_BYTES + 1);
        assert_eq!(
            import_entries(&one_over, PASSPHRASE),
            Err(VaultError::Malformed(IMPORT_TOO_LARGE.to_string()))
        );
    }

    #[test]
    fn an_oversized_file_is_refused_before_it_is_parsed() {
        // Not JSON at all. At the limit it gets as far as the parser, which
        // says so; one byte over, it is turned away on its size alone.
        let parsed = import_entries(&vec![b'x'; MAX_IMPORT_BYTES], PASSPHRASE).unwrap_err();
        assert_eq!(
            parsed,
            VaultError::Malformed("not a vault file: it is not valid JSON (line 1, column 1)".to_string())
        );

        let refused = import_entries(&vec![b'x'; MAX_IMPORT_BYTES + 1], PASSPHRASE).unwrap_err();
        assert_eq!(refused, VaultError::Malformed(IMPORT_TOO_LARGE.to_string()));
    }

    #[test]
    fn a_slot_at_the_argon2id_ceiling_opens() {
        // At the ceiling on each axis in turn. These are real derivations:
        // the reader has to *use* parameters this high, not merely tolerate
        // them — a later version may write them.
        let entries = many_entries(2);
        for at_the_limit in [
            crypto::Argon2Params { m_kib: 262_144, t_cost: 1, p_cost: 1 },
            crypto::Argon2Params { m_kib: 128, t_cost: 10, p_cost: 16 },
        ] {
            let export = export_with_params(&entries, at_the_limit);
            assert_eq!(
                import_entries(&export, PASSPHRASE).unwrap(),
                entries,
                "{at_the_limit:?} is within the limits"
            );
        }
    }

    #[test]
    fn a_slot_one_past_the_argon2id_ceiling_is_refused_and_so_is_a_zero() {
        let refused = Err(VaultError::Kdf(IMPORT_KDF_PARAMS_REFUSED.to_string()));
        for (m_kib, t, p) in [
            (262_145, 3, 4),
            (65_536, 11, 4),
            (65_536, 3, 17),
            (0, 3, 4),
            (65_536, 0, 4),
            (65_536, 3, 0),
        ] {
            assert_eq!(
                import_entries(&export_claiming(m_kib, t, p), PASSPHRASE),
                refused,
                "m_kib={m_kib} t={t} p={p}"
            );
        }

        // The very same crafted file with parameters inside the limits is
        // not refused: the key is derived, and only then does the garbage
        // wrapped key fail — as a wrong passphrase. (Small parameters here;
        // `a_slot_at_the_argon2id_ceiling_opens` covers the ceiling itself.)
        assert_eq!(import_entries(&export_claiming(8, 1, 1), PASSPHRASE), Err(VaultError::WrongPassphrase));
        assert_eq!(
            import_entries(&export_claiming(128, 10, 16), PASSPHRASE),
            Err(VaultError::WrongPassphrase)
        );
    }

    #[test]
    fn the_oversized_parameter_files_from_the_review_are_refused_without_deriving_a_key() {
        use std::time::{Duration, Instant};

        // 1 GiB, 2 GiB and 300 passes: measured on 2026-12-11 at 1.07 GB,
        // 2.15 GB and 12.7 s respectively, from a file of a few hundred
        // bytes.
        let files = [export_claiming(1_048_576, 3, 4), export_claiming(2_097_152, 3, 4), export_claiming(65_536, 300, 4)];
        assert!(files.iter().all(|file| file.len() < 1024), "the attack needs no large file");

        let started = Instant::now();
        for file in &files {
            // The code path: this error is only produced by the parameter
            // check. A derivation would have ended in `WrongPassphrase`.
            assert_eq!(
                import_entries(file, PASSPHRASE),
                Err(VaultError::Kdf(IMPORT_KDF_PARAMS_REFUSED.to_string()))
            );
        }
        // And the time: all three together are refused in far less than
        // any one of the derivations would take.
        let took = started.elapsed();
        assert!(took < Duration::from_secs(1), "refusing took {took:?} — was a key derived?");

        // A value that does not even fit the parameter's type is not a
        // usable passphrase slot at all (as before) — also without deriving.
        assert_eq!(
            import_entries(&export_claiming(1 << 40, 3, 4), PASSPHRASE),
            Err(VaultError::NoPassphraseSlot)
        );
    }

    #[test]
    fn an_export_of_exactly_the_entry_limit_opens_and_one_more_is_refused() {
        let at_the_limit = many_entries(MAX_IMPORT_ENTRIES);
        let export = export_with_params(&at_the_limit, FAST);
        assert_eq!(import_entries(&export, PASSPHRASE).unwrap().len(), MAX_IMPORT_ENTRIES);

        // One more. This version's own export refuses to write such a file
        // (see the export tests below), so this one is sealed past that
        // check — as another writer of the format could.
        let one_over = many_entries(MAX_IMPORT_ENTRIES + 1);
        let key = crypto::VaultKey::generate();
        let wrapped = crypto::wrap_key_with_passphrase_params(&key, PASSPHRASE, FAST).unwrap();
        let file = seal_file(
            FileParts {
                vault_id: Uuid::new_v4(),
                entries: &one_over,
                tombstones: &[],
                payload_fields: &BTreeMap::new(),
                slots: vec![Slot::from_passphrase(&wrapped)],
                file_fields: &BTreeMap::new(),
            },
            &key,
        )
        .unwrap();
        let refused = import_entries(&file, PASSPHRASE).unwrap_err();
        assert_eq!(refused, VaultError::Malformed(IMPORT_TOO_MANY_ENTRIES.to_string()));
        // The payload was decrypted to be counted; none of it is in the
        // refusal.
        let text = refused.to_string();
        for from_the_file in ["JBSWY3DPEHPK3PXP", "user0@example.com", "5001"] {
            assert!(!text.contains(from_the_file), "{text}");
        }
    }

    #[test]
    fn tombstones_in_an_imported_file_do_not_count_toward_the_entry_limit() {
        // A file this version would not write (its exports carry no
        // tombstones) but must read: 5,000 live entries and, beside them,
        // markers of deleted ones in both shapes. An import does nothing
        // with a tombstone, so they are not what the limit is about.
        let key = crypto::VaultKey::generate();
        let wrapped = crypto::wrap_key_with_passphrase_params(&key, PASSPHRASE, FAST).unwrap();
        let mut elements: Vec<JsonValue> = (0..MAX_IMPORT_ENTRIES)
            .map(|i| live_json(Uuid::new_v4(), &format!("user{i}@example.com"), "JBSWY3DPEHPK3PXP"))
            .collect();
        for i in 0..50 {
            elements.push(serde_json::json!({ "id": Uuid::new_v4(), "deleted_at": 1_000 + i }));
            let mut old_shape = live_json(Uuid::new_v4(), &format!("gone{i}@example.com"), "KRSXG5CTMVRXEZLU");
            old_shape["deleted_at"] = serde_json::json!(2_000 + i);
            elements.push(old_shape);
        }
        let file = seal_raw_bytes(
            &serde_json::to_vec(&payload_of(elements.clone())).unwrap(),
            &key,
            vec![Slot::from_passphrase(&wrapped)],
            &[],
        );

        let opened = open_vault_with_passphrase(&file, PASSPHRASE).unwrap();
        assert_eq!(opened.entries.len(), MAX_IMPORT_ENTRIES);
        assert_eq!(opened.tombstones.len(), 100);

        // One more *live* entry is what the limit refuses.
        elements.push(live_json(Uuid::new_v4(), "one-too-many@example.com", "JBSWY3DPEHPK3PXP"));
        let file = seal_raw_bytes(
            &serde_json::to_vec(&payload_of(elements)).unwrap(),
            &key,
            vec![Slot::from_passphrase(&wrapped)],
            &[],
        );
        assert_eq!(
            open_vault_with_passphrase(&file, PASSPHRASE),
            Err(VaultError::Malformed(IMPORT_TOO_MANY_ENTRIES.to_string()))
        );
    }

    #[test]
    fn the_on_device_vault_is_never_refused_for_its_size() {
        // The import limits are about files that come from outside. The
        // vault on the device is the user's only copy of their own data:
        // `open_vault` must open it however large it has grown.
        let key = crypto::VaultKey::generate();
        let entries = many_entries(MAX_IMPORT_ENTRIES + 1);
        let sealed = seal_entries(Uuid::new_v4(), &entries, &key).unwrap();
        assert_eq!(open_entries(&sealed, &key).unwrap().len(), MAX_IMPORT_ENTRIES + 1);

        let larger_than_an_import_may_be = padded_to(sealed, MAX_IMPORT_BYTES + 1);
        assert_eq!(open_entries(&larger_than_an_import_may_be, &key).unwrap(), entries);
    }

    // ---- An export this version's import would refuse is not written ------

    #[test]
    fn an_export_of_exactly_the_account_limit_is_written_and_one_more_is_refused() {
        // At the limit, with tombstones beside the entries (which are not
        // exported and so do not count): written, and it imports.
        let mut at_the_limit = VaultContents::with_entries(Uuid::new_v4(), many_entries(MAX_IMPORT_ENTRIES));
        at_the_limit.tombstones = (0..100).map(|i| Tombstone { id: Uuid::new_v4(), deleted_at: i }).collect();
        let export = seal_export(&at_the_limit, PASSPHRASE, FAST).unwrap();
        assert_eq!(import_entries(&export, PASSPHRASE).unwrap().len(), MAX_IMPORT_ENTRIES);

        // One more account: refused, instead of writing a backup that the
        // import would then refuse on the day it is needed.
        let one_over = VaultContents::with_entries(Uuid::new_v4(), many_entries(MAX_IMPORT_ENTRIES + 1));
        assert_eq!(
            seal_export(&one_over, PASSPHRASE, FAST),
            Err(VaultError::Malformed(EXPORT_TOO_MANY_ENTRIES.to_string()))
        );
    }

    #[test]
    fn the_real_export_function_refuses_an_oversized_vault_before_deriving_a_key() {
        use std::time::{Duration, Instant};

        let one_over = VaultContents::with_entries(Uuid::new_v4(), many_entries(MAX_IMPORT_ENTRIES + 1));
        let started = Instant::now();
        let result = seal_vault_for_export(&one_over, PASSPHRASE);
        let took = started.elapsed();

        assert_eq!(result, Err(VaultError::Malformed(EXPORT_TOO_MANY_ENTRIES.to_string())));
        // Nothing was derived (the standard parameters take well over this
        // in a test build) and nothing was sealed.
        assert!(took < Duration::from_millis(250), "refusing took {took:?}");
    }

    // ---- An export in two steps: derive the key, then seal ----------------

    #[test]
    fn an_export_made_in_two_steps_is_the_same_kind_of_file_as_one_made_in_one() {
        let a = entry(Uuid::new_v4(), "Example", "alice", "JBSWY3DPEHPK3PXP", 100);
        let mut contents = VaultContents::with_entries(Uuid::new_v4(), vec![a.clone()]);
        contents.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 5 });

        // The slow step, with nothing of the vault in hand; then the quick
        // one.
        let export_key = ExportKey::derive_with(PASSPHRASE, FAST).unwrap();
        let export = export_key.seal(&contents).unwrap();

        let opened = open_vault_with_passphrase(&export, PASSPHRASE).unwrap();
        assert_eq!(opened.entries, vec![a]);
        assert!(opened.tombstones.is_empty(), "an export carries no tombstones");
        assert_eq!(opened.vault_id, contents.vault_id);

        let file: VaultFile = serde_json::from_slice(&export).unwrap();
        assert_eq!(file.slots.len(), 1, "exactly the one passphrase slot");
        assert_eq!(file.slots[0].slot_type, "passphrase");
        assert_eq!(open_vault_with_passphrase(&export, "not the passphrase"), Err(VaultError::WrongPassphrase));
    }

    #[test]
    fn every_export_key_is_a_new_random_key_under_a_new_salt_and_is_not_shown() {
        let first = ExportKey::derive_with(PASSPHRASE, FAST).unwrap();
        let second = ExportKey::derive_with(PASSPHRASE, FAST).unwrap();

        // Held in the type that is wiped when it is dropped (a compile
        // error here otherwise) — used or not.
        let (first_key, second_key): (&crypto::VaultKey, &crypto::VaultKey) = (&first.key, &second.key);
        assert_ne!(first_key.as_bytes(), second_key.as_bytes(), "the same passphrase, a different key each time");
        assert_ne!(first.slot, second.slot, "and a different salt and wrapping");
        assert_eq!(format!("{first:?}"), "ExportKey(..)");

        // The slot wraps this key and no other.
        let unwrapped = crypto::unwrap_key_from_passphrase(&first.slot.as_passphrase().unwrap(), PASSPHRASE).unwrap();
        assert_eq!(unwrapped.as_bytes(), first.key.as_bytes());
    }

    #[test]
    fn sealing_with_an_export_key_applies_the_export_limits_itself() {
        // A caller that derives first and seals later (so as not to hold
        // the vault during the derivation) gets the same refusals as one
        // that does both at once: the vault may have grown in between.
        let one_over = VaultContents::with_entries(Uuid::new_v4(), many_entries(MAX_IMPORT_ENTRIES + 1));
        assert_eq!(one_over.check_exportable(), Err(VaultError::Malformed(EXPORT_TOO_MANY_ENTRIES.to_string())));
        assert_eq!(
            ExportKey::derive_with(PASSPHRASE, FAST).unwrap().seal(&one_over),
            Err(VaultError::Malformed(EXPORT_TOO_MANY_ENTRIES.to_string()))
        );

        let at_the_limit = VaultContents::with_entries(Uuid::new_v4(), many_entries(MAX_IMPORT_ENTRIES));
        assert_eq!(at_the_limit.check_exportable(), Ok(()));

        let too_large = vault_with_a_note_of(MAX_IMPORT_BYTES);
        assert_eq!(too_large.check_exportable(), Ok(()), "size is only known once it is sealed");
        assert_eq!(
            ExportKey::derive_with(PASSPHRASE, FAST).unwrap().seal(&too_large),
            Err(VaultError::Malformed(EXPORT_TOO_LARGE.to_string()))
        );
    }

    /// A vault of one entry, carrying `note_len` ASCII characters of
    /// padding in a payload-level field — which an export writes, and which
    /// has no limit of its own: each extra character is one more byte of
    /// payload. (The padding used to be the entry's note; a note now has a
    /// limit, 4,096 characters.)
    fn vault_with_a_note_of(note_len: usize) -> VaultContents {
        let mut e = entry(
            Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap(),
            "Example",
            "alice@example.com",
            "JBSWY3DPEHPK3PXP",
            100,
        );
        e.note = Some("a note".to_string());
        let mut contents =
            VaultContents::with_entries(Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap(), vec![e]);
        contents.carried.payload_fields.insert("padding".to_string(), JsonValue::String("n".repeat(note_len)));
        contents
    }

    #[test]
    fn an_export_of_exactly_the_size_limit_is_written_and_the_next_size_up_is_refused() {
        // The sealed size grows by four bytes (of base64) for every three
        // bytes of payload, so find the note length whose export is exactly
        // 8 MiB — or, if the fixed part of the file does not line up with
        // that, the largest one under it.
        let probe = seal_export(&vault_with_a_note_of(3_000), PASSPHRASE, FAST).unwrap().len();
        let room = MAX_IMPORT_BYTES - probe;
        let at_the_limit = vault_with_a_note_of(3_000 + (room / 4) * 3);

        let export = seal_export(&at_the_limit, PASSPHRASE, FAST).unwrap();
        assert!(
            export.len() <= MAX_IMPORT_BYTES && export.len() + 4 > MAX_IMPORT_BYTES,
            "the largest export that fits: {} of {MAX_IMPORT_BYTES} bytes",
            export.len()
        );
        // What was written is something the import accepts, whole.
        assert_eq!(open_vault_with_passphrase(&export, PASSPHRASE).unwrap(), {
            let mut expected = at_the_limit.clone();
            expected.carried.slots = serde_json::from_slice::<VaultFile>(&export).unwrap().slots;
            expected
        });

        // Three more bytes of padding are four more bytes of file: over.
        let padding = at_the_limit.carried.payload_fields["padding"].as_str().unwrap().len();
        let next_size_up = vault_with_a_note_of(padding + 3);
        assert_eq!(
            seal_export(&next_size_up, PASSPHRASE, FAST),
            Err(VaultError::Malformed(EXPORT_TOO_LARGE.to_string()))
        );
        // The on-device file has no such limit: the same vault is sealed
        // and opened for the device without complaint.
        let key = crypto::VaultKey::generate();
        assert_eq!(open_vault(&seal_vault(&next_size_up, &key).unwrap(), &key).unwrap(), next_size_up);
    }

    // ---- A deleted entry leaves its id and the time, nothing else ---------
    // (FORMAT.md §3a and §10, 2026-12-11)

    #[test]
    fn a_tombstone_is_written_as_its_id_and_deletion_time_and_nothing_else() {
        let key = crypto::VaultKey::generate();
        let live = entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100);
        let gone = Tombstone { id: Uuid::new_v4(), deleted_at: 1_700_000_500 };
        let contents = VaultContents {
            vault_id: Uuid::new_v4(),
            entries: vec![live],
            tombstones: vec![gone],
            carried: Carried::default(),
        };

        let sealed = seal_vault(&contents, &key).unwrap();

        // What is really in the file.
        let payload = payload_json(&sealed, &key);
        let elements = payload["entries"].as_array().unwrap();
        assert_eq!(elements.len(), 2);
        assert_eq!(elements[1], serde_json::json!({ "id": gone.id, "deleted_at": 1_700_000_500 }));
        assert!(elements[0].get("deleted_at").is_none(), "a live entry has no `deleted_at` at all");

        assert_eq!(open_vault(&sealed, &key).unwrap(), contents);
    }

    #[test]
    fn a_full_entry_tombstone_from_before_the_rule_opens_and_loses_everything_but_its_id_and_time() {
        // How a deleted entry was written until 2026-12-11: the whole
        // entry, secret included, with `deleted_at` set — here with an
        // unknown field on it as well.
        let key = crypto::VaultKey::generate();
        let live_id = Uuid::new_v4();
        let gone_id = Uuid::new_v4();
        let mut old_shape = live_json(gone_id, "carol@example.com", "KRSXG5CTMVRXEZLU");
        old_shape["issuer"] = serde_json::json!("Deleted Co");
        old_shape["note"] = serde_json::json!("a note that must not outlive the delete");
        old_shape["deleted_at"] = serde_json::json!(1_700_000_500);
        old_shape["legacy_unknown"] = serde_json::json!("MARKER-ON-A-TOMBSTONE");
        let file = seal_raw(&payload_of(vec![live_json(live_id, "alice@example.com", "JBSWY3DPEHPK3PXP"), old_shape]), &key);

        let opened = open_vault(&file, &key).expect("a file with an old-shape tombstone must still open");
        assert_eq!(opened.entries.len(), 1);
        assert_eq!(opened.entries[0].id, live_id);
        assert_eq!(opened.tombstones, vec![Tombstone { id: gone_id, deleted_at: 1_700_000_500 }]);

        // The next save: nothing of the deleted entry but its marker.
        let saved = seal_vault(&opened, &key).unwrap();
        let payload = payload_json(&saved, &key);
        let text = payload.to_string();
        for gone in [
            "KRSXG5CTMVRXEZLU",
            "carol@example.com",
            "Deleted Co",
            "must not outlive",
            "MARKER-ON-A-TOMBSTONE",
            "legacy_unknown",
        ] {
            assert!(!text.contains(gone), "{gone:?} is still in the payload");
        }
        assert_eq!(payload["entries"][1], serde_json::json!({ "id": gone_id, "deleted_at": 1_700_000_500 }));
        // The live entry beside it is untouched.
        assert!(text.contains("JBSWY3DPEHPK3PXP") && text.contains("alice@example.com"));
    }

    const PRERELEASE_PASSPHRASE: &str = "prerelease-fixture-passphrase-do-not-reuse";

    fn fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {name} must be readable: {e}"))
    }

    /// What both pre-release fixtures hold: two live entries and, in the
    /// old shape, one deleted entry with its secret, issuer, account, note
    /// and an unknown field. Written by the vault crate as it stood at
    /// commit 6c7c7d7, the last before a deleted entry stopped keeping
    /// them.
    fn assert_prerelease_contents(opened: &VaultContents) {
        assert_eq!(opened.vault_id, Uuid::parse_str("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap());
        assert_eq!(opened.entries.len(), 2);
        assert_eq!(opened.entries[0].account, "alice@example.com");
        assert_eq!(opened.entries[0].secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(opened.entries[1].account, "bob@example.com");
        assert_eq!(opened.entries[1].entry_type, EntryType::Hotp);
        assert_eq!(opened.entries[1].counter, Some(5));
        assert!(opened.entries[1].favorite);
        assert_eq!(
            opened.tombstones,
            vec![Tombstone {
                id: Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap(),
                deleted_at: 1_700_000_500
            }]
        );
    }

    #[test]
    fn the_prerelease_device_vault_with_a_full_entry_tombstone_opens_and_its_next_save_holds_no_deleted_secret() {
        let key = crypto::VaultKey::from_bytes([0x42; crypto::KEY_LEN]);
        let bytes = fixture("prerelease_device_vault_with_full_entry_tombstone.ferrumvault");

        // The fixture really is the old shape: the deleted account's secret
        // and the rest of it are in the file.
        let before = payload_json(&bytes, &key).to_string();
        for present in ["KRSXG5CTMVRXEZLU", "carol@example.com", "Deleted Co", "MARKER-ON-A-TOMBSTONE"] {
            assert!(before.contains(present), "precondition: the fixture holds {present:?}");
        }

        let opened = open_vault(&bytes, &key).expect("a pre-release vault must still open");
        assert_prerelease_contents(&opened);

        let after = payload_json(&seal_vault(&opened, &key).unwrap(), &key).to_string();
        for gone in ["KRSXG5CTMVRXEZLU", "carol@example.com", "Deleted Co", "must not outlive", "MARKER-ON-A-TOMBSTONE"] {
            assert!(!after.contains(gone), "{gone:?} survived the save");
        }
        assert!(after.contains("33333333-3333-3333-3333-333333333333"));
        assert!(after.contains("JBSWY3DPEHPK3PXP"), "the live entries are still there");
    }

    #[test]
    fn the_prerelease_export_with_a_full_entry_tombstone_opens_with_its_passphrase() {
        let bytes = fixture("prerelease_export_with_full_entry_tombstone.ferrumvault");
        let opened = open_vault_with_passphrase(&bytes, PRERELEASE_PASSPHRASE)
            .expect("a pre-release export must still open with its passphrase");
        assert_prerelease_contents(&opened);
        assert_eq!(open_vault_with_passphrase(&bytes, "not the passphrase"), Err(VaultError::WrongPassphrase));
    }

    #[test]
    fn a_null_deleted_at_means_a_live_entry_and_the_key_is_not_kept() {
        let key = crypto::VaultKey::generate();
        let id = Uuid::new_v4();
        let mut with_null = live_json(id, "alice@example.com", "JBSWY3DPEHPK3PXP");
        with_null["deleted_at"] = JsonValue::Null;
        with_null["future_entry_field"] = serde_json::json!(42);

        let opened = open_vault(&seal_raw(&payload_of(vec![with_null]), &key), &key).unwrap();
        assert!(opened.tombstones.is_empty());
        assert_eq!(opened.entries.len(), 1);
        assert_eq!(opened.entries[0].id, id);
        assert_eq!(
            opened.entries[0].ext,
            BTreeMap::from([("future_entry_field".to_string(), serde_json::json!(42))]),
            "the unknown field is kept; the null `deleted_at` is not one"
        );
    }

    #[test]
    fn a_deleted_entry_that_cannot_be_read_is_refused_with_the_fixed_message() {
        let key = crypto::VaultKey::generate();
        let id = Uuid::new_v4();
        let tombstone_with = |deleted_at: JsonValue| serde_json::json!({ "id": id, "deleted_at": deleted_at });

        let unreadable: Vec<JsonValue> = vec![
            // `deleted_at` is not a whole number of seconds.
            tombstone_with(serde_json::json!("1700000500")),
            tombstone_with(serde_json::json!(1.5)),
            tombstone_with(serde_json::json!(true)),
            tombstone_with(serde_json::json!({ "at": 1 })),
            tombstone_with(serde_json::json!(u64::MAX)),
            // No usable `id`.
            serde_json::json!({ "deleted_at": 5 }),
            serde_json::json!({ "id": "not-a-uuid", "deleted_at": 5 }),
            serde_json::json!({ "id": 7, "deleted_at": 5 }),
            serde_json::json!({ "id": null, "deleted_at": 5 }),
            // Not an object at all.
            serde_json::json!("deleted"),
            serde_json::json!(5),
            JsonValue::Null,
        ];
        for element in unreadable {
            let file = seal_raw(&payload_of(vec![element.clone()]), &key);
            assert_eq!(open_vault(&file, &key), malformed_payload(), "{element}");
        }

        // A key written twice is never resolved by guessing which one was
        // meant — on a tombstone or on a live entry.
        let id_text = id.to_string();
        let raw_payloads = [
            format!(r#"{{"schema":1,"entries":[{{"id":"{id_text}","deleted_at":null,"deleted_at":5}}]}}"#),
            format!(r#"{{"schema":1,"entries":[{{"id":"{id_text}","deleted_at":5,"deleted_at":5}}]}}"#),
            format!(r#"{{"schema":1,"entries":[{{"id":"{id_text}","id":"{id_text}","deleted_at":5}}]}}"#),
            format!(
                r#"{{"schema":1,"entries":[{{"id":"{id_text}","type":"totp","account":"a","secret":"JBSWY3DPEHPK3PXP","secret":"KRSXG5CTMVRXEZLU","created_at":1,"updated_at":1}}]}}"#
            ),
            format!(
                r#"{{"schema":1,"entries":[{{"id":"{id_text}","type":"totp","account":"a","account":"b","secret":"JBSWY3DPEHPK3PXP","created_at":1,"updated_at":1}}]}}"#
            ),
        ];
        for raw in raw_payloads {
            let file = seal_raw_bytes(raw.as_bytes(), &key, Vec::new(), &[]);
            assert_eq!(open_vault(&file, &key), malformed_payload(), "{raw}");
        }
    }

    #[test]
    fn a_payload_that_does_not_parse_is_reported_without_quoting_any_of_it() {
        // A wrongly typed field: the parser's own message for this names
        // the value it found ("invalid type: string \"JBSWY3DP…\"…"). None
        // of that may reach the error.
        let key = crypto::VaultKey::generate();
        let mut wrong = live_json(Uuid::new_v4(), "alice@example.com", "JBSWY3DPEHPK3PXP");
        wrong["digits"] = serde_json::json!("JBSWY3DPEHPK3PXP-in-the-wrong-place");
        let err = open_vault(&seal_raw(&payload_of(vec![wrong]), &key), &key).unwrap_err();

        assert_eq!(err, VaultError::Malformed(PAYLOAD_MALFORMED.to_string()));
        let text = err.to_string();
        for from_the_payload in ["JBSWY3DPEHPK3PXP", "alice@example.com", "digits", "wrong-place"] {
            assert!(!text.contains(from_the_payload), "{text}");
        }

        // The same for a payload that is not JSON, or not an entries
        // document. (One with no `schema` at all is refused for that — see
        // the schema tests — and not as malformed.)
        for raw in [&b"JBSWY3DPEHPK3PXP"[..], br#"{"schema":1}"#, br#"[]"#, br#"[1]"#, br#""schema""#, b""] {
            let file = seal_raw_bytes(raw, &key, Vec::new(), &[]);
            assert_eq!(open_vault(&file, &key), malformed_payload());
        }
    }

    #[test]
    fn tombstones_are_purged_ninety_days_after_the_delete_and_not_a_second_sooner() {
        const NOW: i64 = 1_800_000_000;
        let id = |n: u128| Uuid::from_u128(n);
        let mut contents = VaultContents::with_entries(
            Uuid::new_v4(),
            vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 1)],
        );
        contents.tombstones = vec![
            Tombstone { id: id(1), deleted_at: NOW },                                // just now
            Tombstone { id: id(2), deleted_at: NOW - TOMBSTONE_RETENTION_SECS + 1 }, // a second inside
            Tombstone { id: id(3), deleted_at: NOW - TOMBSTONE_RETENTION_SECS },     // exactly 90 days
            Tombstone { id: id(4), deleted_at: NOW - TOMBSTONE_RETENTION_SECS - 1 }, // a second past
            Tombstone { id: id(5), deleted_at: 0 },                                  // long ago
            Tombstone { id: id(6), deleted_at: NOW + 1_000 },                        // the clock was ahead
            Tombstone { id: id(7), deleted_at: i64::MIN },
            Tombstone { id: id(8), deleted_at: i64::MAX },
        ];
        assert_eq!(TOMBSTONE_RETENTION_SECS, 7_776_000, "90 days");
        let entries_before = contents.entries.clone();

        assert_eq!(contents.purge_expired_tombstones(NOW), 3);
        assert_eq!(
            contents.tombstones.iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![id(1), id(2), id(3), id(6), id(8)]
        );
        assert_eq!(contents.entries, entries_before, "a purge never touches a live entry");

        // Nothing left to purge; and no clock value makes it panic.
        assert_eq!(contents.purge_expired_tombstones(NOW), 0);
        for now in [i64::MIN, -1, 0, i64::MAX] {
            contents.clone().purge_expired_tombstones(now);
        }
    }

    // ---- Unknown fields are kept at every level (FORMAT.md §7, §10) -------

    fn fields(pairs: &[(&str, JsonValue)]) -> BTreeMap<String, JsonValue> {
        pairs.iter().map(|(name, value)| (name.to_string(), value.clone())).collect()
    }

    /// A slot of a type this version has never heard of.
    fn device_slot() -> Slot {
        Slot {
            slot_type: "device".to_string(),
            fields: fields(&[
                ("device_id", serde_json::json!("7c2f9a")),
                ("wrapped_key", serde_json::json!("b3BhcXVlLXRvLXRoaXMtdmVyc2lvbg==")),
                ("n", serde_json::json!(3)),
            ]),
        }
    }

    /// What a later version might have left in an on-device file, at every
    /// level above the entries.
    fn carried_sample() -> Carried {
        Carried {
            file_fields: fields(&[
                ("future_top_level", serde_json::json!({ "a": 1, "list": [1, "two", null, { "deep": true }] })),
                ("sync_hint", serde_json::json!("phase-3")),
            ]),
            slots: vec![device_slot()],
            payload_fields: fields(&[
                ("future_payload_field", serde_json::json!("keep me")),
                ("groups", serde_json::json!([{ "id": 1, "name": "Work" }, { "id": 2, "name": "Home" }])),
            ]),
        }
    }

    #[test]
    fn unknown_fields_at_every_level_survive_being_opened_changed_and_saved() {
        // A file as a later version would write it, built without this
        // crate's writer: an extra top-level key, a slot of an unknown
        // type, a payload-level key, and an entry-level key.
        let key = crypto::VaultKey::generate();
        let id = Uuid::new_v4();
        let mut future_entry = live_json(id, "alice@example.com", "JBSWY3DPEHPK3PXP");
        future_entry["future_entry_field"] = serde_json::json!({ "icon": "bank", "n": 42 });
        let mut payload = payload_of(vec![future_entry, serde_json::json!({ "id": Uuid::new_v4(), "deleted_at": 77 })]);
        payload["future_payload_field"] = serde_json::json!("keep me");
        payload["groups"] = serde_json::json!([{ "id": 1, "name": "Work" }, { "id": 2, "name": "Home" }]);
        let file = seal_raw_bytes(
            &serde_json::to_vec(&payload).unwrap(),
            &key,
            vec![device_slot()],
            &[
                ("future_top_level", serde_json::json!({ "a": 1, "list": [1, "two", null, { "deep": true }] })),
                ("sync_hint", serde_json::json!("phase-3")),
            ],
        );

        // Opened: all of it is in hand.
        let opened = open_vault(&file, &key).unwrap();
        assert_eq!(opened.carried, carried_sample());
        assert_eq!(opened.entries[0].ext["future_entry_field"], serde_json::json!({ "icon": "bank", "n": 42 }));

        // What the app does next: changes something and saves.
        let mut changed = opened.clone();
        changed.entries[0].favorite = true;
        changed.entries.push(entry(Uuid::new_v4(), "New", "new@example.com", "KRSXG5CTMVRXEZLU", 5));
        let saved = seal_vault(&changed, &key).unwrap();

        // Look at the bytes, not at this crate's own reading of them. Until
        // 2026-12-11 every one of these was gone after the first save.
        let raw: JsonValue = serde_json::from_slice(&saved).unwrap();
        assert_eq!(raw["future_top_level"], serde_json::json!({ "a": 1, "list": [1, "two", null, { "deep": true }] }));
        assert_eq!(raw["sync_hint"], "phase-3");
        assert_eq!(raw["slots"], serde_json::to_value(vec![device_slot()]).unwrap());
        let saved_payload = payload_json(&saved, &key);
        assert_eq!(saved_payload["future_payload_field"], "keep me");
        assert_eq!(saved_payload["groups"], serde_json::json!([{ "id": 1, "name": "Work" }, { "id": 2, "name": "Home" }]));
        assert_eq!(saved_payload["entries"][0]["future_entry_field"], serde_json::json!({ "icon": "bank", "n": 42 }));
        assert_eq!(saved_payload["entries"][0]["favorite"], true);

        // And it is stable: open and save again, as many times as the app
        // is used.
        let mut current = saved;
        for _ in 0..3 {
            let reopened = open_vault(&current, &key).unwrap();
            assert_eq!(reopened, changed);
            current = seal_vault(&reopened, &key).unwrap();
        }
    }

    #[test]
    fn unknown_fields_inside_a_slot_this_version_knows_are_kept_too() {
        // An on-device file that carries a `passphrase`-type slot with a
        // field no version has defined yet. It is not this version's to
        // use (the key comes from the device) or to tidy.
        let key = crypto::VaultKey::generate();
        let wrapped = crypto::wrap_key_with_passphrase_params(&key, PASSPHRASE, FAST).unwrap();
        let mut slot = Slot::from_passphrase(&wrapped);
        slot.fields.insert("hint_id".to_string(), serde_json::json!(12));
        slot.fields.insert("created".to_string(), serde_json::json!("2027-01-01"));

        let mut contents = VaultContents::new(Uuid::new_v4());
        contents.carried.slots = vec![slot.clone()];
        let saved = seal_vault(&contents, &key).unwrap();

        let raw: JsonValue = serde_json::from_slice(&saved).unwrap();
        assert_eq!(raw["slots"][0]["hint_id"], 12);
        assert_eq!(raw["slots"][0]["created"], "2027-01-01");
        assert_eq!(open_vault(&saved, &key).unwrap().carried.slots, vec![slot]);
    }

    #[test]
    fn a_slot_of_an_unknown_type_is_carried_and_never_used() {
        let key = crypto::VaultKey::generate();
        let entries = many_entries(2);

        // On the device: the file opens with the device's key; the slot is
        // not consulted.
        let mut contents = VaultContents::with_entries(Uuid::new_v4(), entries.clone());
        contents.carried.slots = vec![device_slot()];
        let at_rest = seal_vault(&contents, &key).unwrap();
        assert_eq!(open_vault(&at_rest, &key).unwrap(), contents);
        // A passphrase finds nothing to open it with.
        assert_eq!(open_vault_with_passphrase(&at_rest, PASSPHRASE), Err(VaultError::NoPassphraseSlot));

        // In an export: an unknown slot ahead of the passphrase slot does
        // not get in the way…
        let wrapped = crypto::wrap_key_with_passphrase_params(&key, PASSPHRASE, FAST).unwrap();
        let payload = serde_json::to_vec(&payload_of(vec![live_json(entries[0].id, "alice@example.com", "JBSWY3DPEHPK3PXP")])).unwrap();
        let export = seal_raw_bytes(&payload, &key, vec![device_slot(), Slot::from_passphrase(&wrapped)], &[]);
        let opened = open_vault_with_passphrase(&export, PASSPHRASE).unwrap();
        assert_eq!(opened.entries.len(), 1);
        assert_eq!(opened.carried.slots[0], device_slot());

        // …and a slot that *looks* exactly like a passphrase slot but says
        // it is something else is not tried as one.
        let mut lookalike = Slot::from_passphrase(&wrapped);
        lookalike.slot_type = "recovery".to_string();
        let export = seal_raw_bytes(&payload, &key, vec![lookalike], &[]);
        assert_eq!(open_vault_with_passphrase(&export, PASSPHRASE), Err(VaultError::NoPassphraseSlot));
    }

    #[test]
    fn carried_slots_and_payload_fields_are_authenticated_and_unknown_top_level_fields_are_not() {
        let key = crypto::VaultKey::generate();
        let mut contents = VaultContents::with_entries(Uuid::new_v4(), many_entries(1));
        contents.carried = carried_sample();
        let saved = seal_vault(&contents, &key).unwrap();
        let original: JsonValue = serde_json::from_slice(&saved).unwrap();
        let reopen = |file: &JsonValue| open_vault(&serde_json::to_vec(file).unwrap(), &key);

        // A carried slot is part of the authenticated header (§5a): change
        // one of its fields, remove it, or add another, and the file no
        // longer opens.
        let mut changed_slot = original.clone();
        changed_slot["slots"][0]["n"] = serde_json::json!(4);
        assert_eq!(reopen(&changed_slot), Err(VaultError::Tampered));
        let mut removed_slot = original.clone();
        removed_slot["slots"] = serde_json::json!([]);
        assert_eq!(reopen(&removed_slot), Err(VaultError::Tampered));
        let mut added_slot = original.clone();
        added_slot["slots"].as_array_mut().unwrap().push(serde_json::json!({ "type": "other" }));
        assert_eq!(reopen(&added_slot), Err(VaultError::Tampered));

        // The payload-level fields are inside the ciphertext: there is
        // nothing to edit short of the tamper tests above.

        // An unknown top-level field is neither: it is outside the payload
        // and outside the five authenticated header fields, which are
        // frozen. Whoever can write the file can change it, drop it or add
        // one, and the file opens all the same — with whatever they left.
        let mut changed_field = original.clone();
        changed_field["sync_hint"] = serde_json::json!("changed by someone else");
        assert_eq!(
            reopen(&changed_field).unwrap().carried.file_fields["sync_hint"],
            serde_json::json!("changed by someone else")
        );
        let mut removed_field = original.clone();
        removed_field.as_object_mut().unwrap().remove("future_top_level");
        assert!(!reopen(&removed_field).unwrap().carried.file_fields.contains_key("future_top_level"));
        let mut added_field = original.clone();
        added_field["planted"] = serde_json::json!(true);
        assert_eq!(reopen(&added_field).unwrap().carried.file_fields["planted"], serde_json::json!(true));
        // The entries are untouched by any of that.
        assert_eq!(reopen(&added_field).unwrap().entries, contents.entries);
    }

    #[test]
    fn nothing_carried_can_shadow_a_name_this_version_writes_at_any_level() {
        // What made vaults unopenable in the first review, one level up
        // each time: a carried field named like one this version writes.
        // None of these can come out of `open_vault` (the real field takes
        // the name), so this is about a caller that builds `Carried` by
        // hand — and about never writing a file that cannot be read back.
        let key = crypto::VaultKey::generate();
        let mut contents = VaultContents::with_entries(Uuid::new_v4(), many_entries(2));
        contents.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 9 });
        contents.carried = carried_sample();
        let honest = contents.clone();

        for name in RESERVED_FILE_FIELDS {
            contents.carried.file_fields.insert(name.to_string(), serde_json::json!("x"));
        }
        for name in RESERVED_PAYLOAD_FIELDS {
            contents.carried.payload_fields.insert(name.to_string(), serde_json::json!("x"));
        }
        for name in RESERVED_SLOT_FIELDS {
            contents.carried.slots[0].fields.insert(name.to_string(), serde_json::json!("passphrase"));
        }

        // The hazard is real: written as they stand, each of these is an
        // object with a key twice, and none of them reads back.
        let file_as_is = VaultFile {
            format: FORMAT_NAME.to_string(),
            version: CURRENT_VERSION,
            vault_id: contents.vault_id,
            slots: Vec::new(),
            cipher: CIPHER_NAME.to_string(),
            nonce: String::new(),
            payload: String::new(),
            ext: contents.carried.file_fields.clone(),
        };
        assert!(serde_json::from_slice::<VaultFile>(&serde_json::to_vec(&file_as_is).unwrap()).is_err());
        assert!(serde_json::from_slice::<Slot>(&serde_json::to_vec(&contents.carried.slots[0]).unwrap()).is_err());
        let payload_as_is = PayloadOut {
            schema: PAYLOAD_SCHEMA,
            entries: Vec::new(),
            ext: contents.carried.payload_fields.iter().map(|(k, v)| (k.as_str(), v)).collect(),
        };
        assert!(serde_json::from_slice::<PayloadIn>(&serde_json::to_vec(&payload_as_is).unwrap()).is_err());

        // Sealed by this crate, the vault opens — as the honest one: the
        // real fields win, the genuinely unknown ones are all still there.
        let saved = seal_vault(&contents, &key).unwrap();
        assert_eq!(open_vault(&saved, &key).expect("a vault this crate sealed must always open again"), honest);

        // The export path shares the guard for the level it carries.
        let export = seal_export(&contents, PASSPHRASE, FAST).unwrap();
        let imported = open_vault_with_passphrase(&export, PASSPHRASE).unwrap();
        assert_eq!(imported.entries, honest.entries);
        assert_eq!(imported.carried.payload_fields, honest.carried.payload_fields);
    }

    #[test]
    fn an_export_carries_the_entries_and_the_payload_level_fields_and_nothing_else_of_the_device_file() {
        let mut contents = VaultContents::with_entries(Uuid::new_v4(), many_entries(3));
        contents.entries[0].ext.insert("future_entry_field".to_string(), serde_json::json!(42));
        contents.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 1_700_000_500 });
        contents.carried = carried_sample();

        let export = seal_export(&contents, PASSPHRASE, FAST).unwrap();

        // The file itself: the seven keys and no others; exactly one slot,
        // the passphrase one — not the device's.
        let raw: JsonValue = serde_json::from_slice(&export).unwrap();
        assert_eq!(keys_of(&raw), names(RESERVED_FILE_FIELDS));
        assert_eq!(raw["slots"].as_array().unwrap().len(), 1);
        assert_eq!(raw["slots"][0]["type"], "passphrase");

        // The payload: the live entries with their own unknown fields, the
        // payload-level fields, and no tombstone.
        let export_key = export_payload_key(&export, PASSPHRASE);
        let payload = payload_json(&export, &export_key);
        assert_eq!(payload["future_payload_field"], "keep me");
        assert_eq!(payload["groups"].as_array().unwrap().len(), 2);
        let elements = payload["entries"].as_array().unwrap();
        assert_eq!(elements.len(), 3);
        assert!(elements.iter().all(|element| element.get("deleted_at").is_none()));
        assert_eq!(elements[0]["future_entry_field"], 42);

        // Read back the way an import reads it.
        let imported = open_vault_with_passphrase(&export, PASSPHRASE).unwrap();
        assert_eq!(imported.vault_id, contents.vault_id);
        assert_eq!(imported.entries, contents.entries);
        assert!(imported.tombstones.is_empty());
        assert_eq!(imported.carried.payload_fields, contents.carried.payload_fields);
        assert!(imported.carried.file_fields.is_empty());
    }

    #[test]
    fn an_import_brings_in_the_files_entries_and_none_of_its_other_fields() {
        // The file being imported carries its own unknown fields at every
        // level. The importing vault takes the entries (each with its own
        // unknown fields) and keeps what *it* carries, untouched.
        let key = crypto::VaultKey::generate();
        let wrapped = crypto::wrap_key_with_passphrase_params(&key, PASSPHRASE, FAST).unwrap();
        let incoming_id = Uuid::new_v4();
        let mut incoming_entry = live_json(incoming_id, "carol@example.com", "KRSXG5CTMVRXEZLU");
        incoming_entry["future_entry_field"] = serde_json::json!("travels with the entry");
        let mut payload = payload_of(vec![incoming_entry]);
        payload["groups"] = serde_json::json!([{ "id": 9, "name": "Theirs" }]);
        payload["their_payload_field"] = serde_json::json!(true);
        let file = seal_raw_bytes(
            &serde_json::to_vec(&payload).unwrap(),
            &key,
            vec![Slot::from_passphrase(&wrapped)],
            &[("their_top_level", serde_json::json!("theirs"))],
        );
        let imported = open_vault_with_passphrase(&file, PASSPHRASE).unwrap();

        let mut existing = VaultContents::with_entries(Uuid::new_v4(), many_entries(1));
        existing.carried = carried_sample();
        let (merged, report) = import_asking_nothing(&existing, &imported.entries, 10_000);

        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(merged.carried, existing.carried, "this vault's own carried fields, and only those");
        assert_eq!(merged.vault_id, existing.vault_id);
        assert_eq!(merged.entries[1].id, incoming_id);
        assert_eq!(merged.entries[1].ext["future_entry_field"], "travels with the entry");
    }

    #[test]
    fn carried_numbers_come_back_as_the_same_numbers() {
        // What "unchanged" means for a number (see `Carried`): whole
        // numbers in the 64-bit ranges and doubles come back exactly, save
        // after save.
        let key = crypto::VaultKey::generate();
        let numbers = serde_json::json!([
            0, -1, 1, i64::MIN, i64::MAX, u64::MAX, 4294967296u64, 0.1, -0.5, 1e-7, 1.5e300, 5e-324,
            0.30000000000000004, 123456789.12345679, 1.7976931348623157e308
        ]);
        let mut contents = VaultContents::new(Uuid::new_v4());
        contents.carried.file_fields.insert("numbers".to_string(), numbers.clone());
        contents.carried.payload_fields.insert("numbers".to_string(), numbers.clone());

        let mut current = seal_vault(&contents, &key).unwrap();
        for _ in 0..4 {
            let reopened = open_vault(&current, &key).unwrap();
            assert_eq!(reopened.carried.file_fields["numbers"], numbers);
            assert_eq!(reopened.carried.payload_fields["numbers"], numbers);
            current = seal_vault(&reopened, &key).unwrap();
        }

        // A number written with more digits than a double holds, or a whole
        // number past 64 bits, is rounded to the nearest double the first
        // time it is read — and is that same double from then on.
        let raw = br#"{"schema":1,"entries":[],"big":18446744073709551616,"long":0.1000000000000000055511151231257827}"#;
        let first = open_vault(&seal_raw_bytes(raw, &key, Vec::new(), &[]), &key).unwrap();
        assert_eq!(first.carried.payload_fields["big"], serde_json::json!(18446744073709551616.0));
        assert_eq!(first.carried.payload_fields["long"], serde_json::json!(0.1));
        let second = open_vault(&seal_vault(&first, &key).unwrap(), &key).unwrap();
        assert_eq!(second, first);
    }

    // ---- Any payload at all: never a panic, never a half-read vault -------

    /// A JSON value of any shape, a few levels deep.
    fn any_json() -> impl Strategy<Value = JsonValue> {
        let leaf = proptest::prop_oneof![
            proptest::strategy::Just(JsonValue::Null),
            proptest::bool::ANY.prop_map(JsonValue::from),
            proptest::num::i64::ANY.prop_map(JsonValue::from),
            proptest::num::u64::ANY.prop_map(JsonValue::from),
            proptest::num::f64::NORMAL.prop_map(JsonValue::from),
            "[a-zA-Z0-9 _:-]{0,12}".prop_map(JsonValue::from),
            proptest::strategy::Just(JsonValue::from("11111111-1111-1111-1111-111111111111")),
        ];
        leaf.prop_recursive(3, 16, 4, |inner| {
            proptest::prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(JsonValue::Array),
                proptest::collection::btree_map("[a-z_]{1,10}", inner, 0..4)
                    .prop_map(|map| JsonValue::Object(map.into_iter().collect())),
            ]
        })
    }

    /// A key of an `entries` element: usually one this version gives a
    /// meaning to, sometimes not.
    fn element_key() -> impl Strategy<Value = String> {
        proptest::prop_oneof![
            4 => proptest::sample::select(RESERVED_ENTRY_FIELDS).prop_map(str::to_string),
            1 => "[a-z_]{1,10}",
        ]
    }

    /// An element of `entries`: a valid live entry to which a few changes
    /// have been made — keys removed, values replaced by anything, unknown
    /// keys added, a `deleted_at` of every kind.
    fn any_element() -> impl Strategy<Value = JsonValue> {
        let changes = proptest::collection::vec((element_key(), proptest::option::of(any_json())), 0..4);
        (changes, proptest::bool::ANY).prop_map(|(changes, minimal_tombstone)| {
            let mut element = if minimal_tombstone {
                serde_json::json!({ "id": "22222222-2222-2222-2222-222222222222", "deleted_at": 5 })
            } else {
                live_json(
                    Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
                    "alice@example.com",
                    "JBSWY3DPEHPK3PXP",
                )
            };
            let object = element.as_object_mut().unwrap();
            for (key, value) in changes {
                match value {
                    Some(value) => {
                        object.insert(key, value);
                    }
                    None => {
                        object.remove(&key);
                    }
                }
            }
            element
        })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2000))]

        /// The decrypted payload of an imported file is whatever its author
        /// chose to put there. Whatever that is, opening it either fails
        /// with the one fixed message or gives a vault that this crate
        /// writes back and reads again as exactly the same vault — and every
        /// element that carried a `deleted_at` came out as a bare tombstone,
        /// never as a live entry.
        #[test]
        fn any_payload_is_either_refused_or_read_into_something_that_saves_and_reopens_unchanged(
            elements in proptest::collection::vec(any_element(), 0..5),
            extra in proptest::collection::btree_map("[a-z_]{1,10}", any_json(), 0..3),
            schema in proptest::option::of(any_json()),
        ) {
            let key = crypto::VaultKey::from_bytes([7u8; crypto::KEY_LEN]);
            let mut payload = payload_of(elements.clone());
            for (name, value) in extra {
                // Extra keys beside the two this version reads, not instead
                // of them.
                if !RESERVED_PAYLOAD_FIELDS.contains(&name.as_str()) {
                    payload[name.as_str()] = value;
                }
            }
            if let Some(schema) = schema {
                payload["schema"] = schema;
            }
            let file = seal_raw(&payload, &key);

            // What the file holds, element for element, before the ids are
            // settled (which `open_vault` does on top of this).
            let as_read = read_file(&file).and_then(|parsed| decrypt_contents(parsed, &key));
            let schema_is_one = payload["schema"].as_u64() == Some(1);

            match open_vault(&file, &key) {
                Err(e) => {
                    proptest::prop_assert_eq!(as_read, Err(e.clone()));
                    if schema_is_one {
                        proptest::prop_assert_eq!(e, VaultError::Malformed(PAYLOAD_MALFORMED.to_string()));
                    } else {
                        // Any other schema — whatever else is right or wrong
                        // with the payload — is refused as that.
                        proptest::prop_assert!(matches!(e, VaultError::UnsupportedSchema(_)), "{:?}", e);
                    }
                }
                Ok(opened) => {
                    proptest::prop_assert!(schema_is_one);
                    let as_read = as_read.unwrap();
                    let deleted = payload["entries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|element| element.get("deleted_at").is_some_and(|value| !value.is_null()))
                        .count();
                    proptest::prop_assert_eq!(as_read.tombstones.len(), deleted);
                    proptest::prop_assert_eq!(as_read.entries.len() + deleted, elements.len());

                    // Opened, every id means one thing, and no account that
                    // was in the file is gone.
                    let live_ids: BTreeSet<Uuid> = opened.entries.iter().map(|e| e.id).collect();
                    proptest::prop_assert_eq!(live_ids.len(), opened.entries.len());
                    let deleted_ids: BTreeSet<Uuid> = opened.tombstones.iter().map(|t| t.id).collect();
                    proptest::prop_assert_eq!(deleted_ids.len(), opened.tombstones.len());
                    proptest::prop_assert!(live_ids.is_disjoint(&deleted_ids));
                    for read in &as_read.entries {
                        proptest::prop_assert!(opened.entries.iter().any(|kept| kept.secret == read.secret));
                    }

                    let saved = seal_vault(&opened, &key).unwrap();
                    proptest::prop_assert_eq!(open_vault(&saved, &key), Ok(opened.clone()));

                    // And in what was saved, a tombstone is two keys.
                    let saved_payload = payload_json(&saved, &key);
                    for element in saved_payload["entries"].as_array().unwrap() {
                        if element.get("deleted_at").is_some() {
                            proptest::prop_assert_eq!(keys_of(element), names(&["id", "deleted_at"]));
                        }
                    }
                }
            }
        }
    }
    // ======================================================================
    // Third security review, and two decisions of the owner's (2026-12-11)
    // ======================================================================

    use std::cell::{Cell, RefCell};

    /// Something done to an export's bytes between sealing and reading back.
    type Tamper = Box<dyn Fn(Vec<u8>) -> Vec<u8>>;

    thread_local! {
        /// Lookups and changes `merge_state` has made on this thread.
        static MERGE_STEPS: Cell<usize> = const { Cell::new(0) };
        /// Times the "same account" comparator has been run on this thread.
        static ENTRIES_COMPARED: Cell<usize> = const { Cell::new(0) };
        /// What to do to an export between sealing it and reading it back.
        static EXPORT_TAMPER: RefCell<Option<Tamper>> = const { RefCell::new(None) };
    }

    pub(super) fn note_merge_step() {
        MERGE_STEPS.with(|steps| steps.set(steps.get() + 1));
    }

    pub(super) fn note_entry_compared() {
        ENTRIES_COMPARED.with(|compared| compared.set(compared.get() + 1));
    }

    pub(super) fn between_sealing_and_reading_back(sealed: Vec<u8>) -> Vec<u8> {
        EXPORT_TAMPER.with(|tamper| match tamper.borrow().as_ref() {
            Some(tamper) => tamper(sealed),
            None => sealed,
        })
    }

    /// What `action` returned, how many steps the merge index took for it,
    /// and how many times one entry was compared with another.
    fn work_done_by<R>(action: impl FnOnce() -> R) -> (R, usize, usize) {
        MERGE_STEPS.with(|steps| steps.set(0));
        ENTRIES_COMPARED.with(|compared| compared.set(0));
        let result = action();
        (result, MERGE_STEPS.with(Cell::get), ENTRIES_COMPARED.with(Cell::get))
    }

    // ---- 2. An import looks entries up; it does not walk the vault ---------

    /// "Nothing to choose" between an entry of the vault and an entry of the
    /// file that are a pair — the same entry, or the same account — written
    /// out from the rule and with none of the import's own code: the file's
    /// has no issuer, account name or note of its own (each absent, empty,
    /// or the vault's); the same type, algorithm and digits; for TOTP the
    /// same period (an absent one is 30); for HOTP a counter in the file
    /// that is not higher (an absent one is 0).
    fn nothing_to_choose(in_the_vault: &Entry, in_the_file: &Entry) -> bool {
        let period = |e: &Entry| e.period.unwrap_or(30);
        let counter = |e: &Entry| e.counter.unwrap_or(0);
        let same_codes = in_the_vault.entry_type == in_the_file.entry_type
            && in_the_vault.algorithm == in_the_file.algorithm
            && in_the_vault.digits == in_the_file.digits
            && match in_the_vault.entry_type {
                EntryType::Totp => period(in_the_vault) == period(in_the_file),
                EntryType::Hotp => counter(in_the_file) <= counter(in_the_vault),
            };
        let none_of_its_own = |theirs: Option<&str>, here: Option<&str>| match theirs {
            None | Some("") => true,
            Some(text) => here == Some(text),
        };
        same_codes
            && none_of_its_own(in_the_file.issuer.as_deref(), in_the_vault.issuer.as_deref())
            && none_of_its_own(Some(&in_the_file.account), Some(&in_the_vault.account))
            && none_of_its_own(in_the_file.note.as_deref(), in_the_vault.note.as_deref())
    }

    /// The vault's entry after "use the file's", written out the same way:
    /// what differs is taken, what does not is left as it is, a text the
    /// file has not got is not taken, and a counter is never taken from
    /// behind.
    fn edited_from_the_file(in_the_vault: &Entry, in_the_file: &Entry, now: i64) -> Entry {
        let mut edited = in_the_vault.clone();
        if in_the_vault.entry_type != in_the_file.entry_type {
            edited.entry_type = in_the_file.entry_type;
            edited.period = in_the_file.period;
            edited.counter = in_the_file.counter;
        } else if in_the_vault.entry_type == EntryType::Totp {
            if in_the_vault.period.unwrap_or(30) != in_the_file.period.unwrap_or(30) {
                edited.period = in_the_file.period;
            }
        } else if in_the_file.counter.unwrap_or(0) > in_the_vault.counter.unwrap_or(0) {
            edited.counter = in_the_file.counter;
        }
        if in_the_vault.algorithm != in_the_file.algorithm {
            edited.algorithm = in_the_file.algorithm;
        }
        if in_the_vault.digits != in_the_file.digits {
            edited.digits = in_the_file.digits;
        }
        if in_the_file.issuer.as_deref().is_some_and(|issuer| !issuer.is_empty()) && in_the_file.issuer != in_the_vault.issuer {
            edited.issuer.clone_from(&in_the_file.issuer);
        }
        if !in_the_file.account.is_empty() && in_the_file.account != in_the_vault.account {
            edited.account.clone_from(&in_the_file.account);
        }
        if in_the_file.note.as_deref().is_some_and(|note| !note.is_empty()) && in_the_file.note != in_the_vault.note {
            edited.note.clone_from(&in_the_file.note);
        }
        edited.updated_at = now;
        edited
    }

    /// What the import's rules say, written from `FORMAT.md` §6 the long
    /// way round and with none of the import's own code: every lookup is a
    /// walk over the vault or over the file. This is what an import *is*;
    /// `prepare_import` and `apply` are held to it below. `choices` are
    /// taken one at a time, as questions come up; the ids of the vault
    /// entries asked about are returned too.
    fn import_by_scanning(
        existing: &VaultContents,
        incoming: &[Entry],
        choices: &[ConflictChoice],
        now: i64,
    ) -> (VaultContents, MergeReport, Vec<Uuid>) {
        // Of the file's entries with one id and one secret, the newest
        // counts — the earliest of them, if they are equal. (Entries with
        // one id and different secrets are different entries, and each
        // of them counts.)
        let is_considered = |index: usize| {
            let mut considered = index;
            for (other, copy) in incoming.iter().enumerate() {
                if copy.id == incoming[index].id
                    && copy.secret == incoming[index].secret
                    && (copy.updated_at > incoming[considered].updated_at
                        || (copy.updated_at == incoming[considered].updated_at && other < considered))
                {
                    considered = other;
                }
            }
            considered == index
        };
        // Whether the file gives the id of its entry at `index` to that
        // entry: the first entry of the file with that id has its secret.
        let has_its_id = |index: usize| {
            let first = incoming.iter().find(|e| e.id == incoming[index].id).expect("the entry itself has it");
            first.secret == incoming[index].secret
        };
        let same_account = |a: &Entry, b: &Entry| {
            find_duplicate(std::slice::from_ref(a), b.secret.expose(), b.issuer.as_deref(), &b.account).is_some()
        };
        // The vault's entry of an id: the first live one that has it.
        let found_by_id = |id: Uuid| existing.entries.iter().position(|e| e.id == id);
        // Whether the vault's entry at `position` is itself in the file:
        // it is the vault's entry of its id, and some entry of the file
        // has that id and its secret. (One of the file's entries with
        // both is always one that counts.)
        let itself_in_the_file = |position: usize| {
            let in_the_vault = &existing.entries[position];
            found_by_id(in_the_vault.id) == Some(position)
                && incoming.iter().any(|in_the_file| in_the_file.id == in_the_vault.id && in_the_file.secret == in_the_vault.secret)
        };
        // Whether the file holds the version of the vault's entry at
        // `position`: some entry of the file that counts is the same
        // account and has nothing to choose against it.
        let held_by_the_file = |position: usize| {
            let in_the_vault = &existing.entries[position];
            incoming.iter().enumerate().any(|(index, in_the_file)| {
                same_account(in_the_file, in_the_vault)
                    && nothing_to_choose(in_the_vault, in_the_file)
                    && is_considered(index)
            })
        };

        let mut result = existing.clone();
        let mut report = MergeReport::default();
        let mut asked_about = Vec::new();
        let mut choices = choices.iter();
        let mut edited: Vec<usize> = Vec::new();
        // Every id something uses: the vault's, live and deleted, and the
        // file's. New ids are counted up from the id of the first entry
        // that needs one.
        let mut ids_in_use: Vec<Uuid> = existing
            .entries
            .iter()
            .map(|e| e.id)
            .chain(existing.tombstones.iter().map(|t| t.id))
            .chain(incoming.iter().map(|e| e.id))
            .collect();
        let mut last_tried: Option<u128> = None;

        for (index, inc) in incoming.iter().enumerate() {
            if !is_considered(index) {
                report.skipped += 1;
                continue;
            }

            // Rule 1: the vault's entry of this id, if it is the same
            // entry — if it has the same secret.
            let its_id_is_live = found_by_id(inc.id);
            let the_same_entry = its_id_is_live.filter(|&position| existing.entries[position].secret == inc.secret);

            // What the vault had of this account before the import,
            // leaving out any entry that is itself in the file.
            let of_its_account: Vec<usize> = existing
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| same_account(e, inc))
                .filter(|(position, _)| !itself_in_the_file(*position))
                .map(|(position, _)| position)
                .collect();
            // One of them has everything this entry has.
            let the_vault_has_it = of_its_account.iter().any(|&position| nothing_to_choose(&existing.entries[position], inc));

            let asked_against = match the_same_entry {
                // The same entry: skipped if it offers nothing, or the
                // vault has its version elsewhere; otherwise asked about.
                Some(position) => {
                    if nothing_to_choose(&existing.entries[position], inc) || the_vault_has_it {
                        report.skipped += 1;
                        continue;
                    }
                    Some(position)
                }
                // Rule 2: skipped if the vault has it; otherwise asked
                // about against the first the file does not hold itself.
                None => {
                    if the_vault_has_it {
                        report.skipped += 1;
                        continue;
                    }
                    of_its_account.into_iter().find(|&position| !held_by_the_file(position))
                }
            };

            let mut add = asked_against.is_none();
            if let Some(position) = asked_against {
                asked_about.push(existing.entries[position].id);
                match choices.next().expect("a choice for every question") {
                    ConflictChoice::KeepExisting => report.skipped += 1,
                    // The vault's entry is edited — once. After that it has
                    // been used for an entry of this file already.
                    ConflictChoice::UseIncoming if !edited.contains(&position) => {
                        edited.push(position);
                        result.entries[position] = edited_from_the_file(&existing.entries[position], inc, now);
                        report.updated += 1;
                    }
                    ConflictChoice::UseIncoming | ConflictChoice::KeepBoth => add = true,
                }
            }
            if add {
                let mut entry = inc.clone();
                if its_id_is_live.is_some() || !has_its_id(index) {
                    // Its id stays with the vault's entry, or is another
                    // entry's in the file: it comes in under the next
                    // number nothing uses.
                    let mut number = last_tried.unwrap_or(inc.id.as_u128()).wrapping_add(1);
                    while ids_in_use.contains(&Uuid::from_u128(number)) {
                        number = number.wrapping_add(1);
                    }
                    last_tried = Some(number);
                    entry.id = Uuid::from_u128(number);
                    ids_in_use.push(entry.id);
                } else if result.tombstones.iter().any(|t| t.id == inc.id) {
                    // Rule 3, for an entry that comes in under an id that
                    // was deleted here.
                    result.tombstones.retain(|t| t.id != inc.id);
                    entry.updated_at = entry.updated_at.max(now);
                }
                result.entries.push(entry);
                report.added += 1;
            }
        }
        (result, report, asked_about)
    }

    /// The three choices, over and over: as many as are asked for.
    fn choices_in_turn(count: usize) -> Vec<ConflictChoice> {
        [ConflictChoice::KeepExisting, ConflictChoice::UseIncoming, ConflictChoice::KeepBoth]
            .into_iter()
            .cycle()
            .take(count)
            .collect()
    }

    /// A vault of `live` accounts and `deleted` tombstones, and an import
    /// of `incoming` entries that between them meet every rule. A quarter
    /// have the id of a live entry and were changed later: of those a
    /// quarter are that entry with another digit count (asked about), a
    /// quarter are another entry — another secret — under that id (given a
    /// new id), and the rest are that entry as the vault has it. A quarter
    /// are older copies of live entries, a quarter new, and of the last
    /// quarter half are deleted entries coming back, a quarter the same
    /// account under another id exactly as the vault has it, and a quarter
    /// the same account with other settings (asked about). Every issuer is
    /// the same, nearly every secret, and the account names differ only at
    /// the end — the shape that made the old merge slowest.
    fn a_vault_and_an_import(live: usize, deleted: usize, incoming: usize) -> (VaultContents, Vec<Entry>) {
        let id = |kind: u128, n: usize| Uuid::from_u128((kind << 64) | n as u128);
        let named = |id: Uuid, n: usize, updated_at: i64| {
            entry(id, "The same issuer for all of them", &format!("an account name that is long {n:08}"), "JBSWY3DPEHPK3PXP", updated_at)
        };

        let mut vault = VaultContents::with_entries(Uuid::from_u128(7), (0..live).map(|n| named(id(1, n), n, 100)).collect());
        vault.tombstones = (0..deleted).map(|n| Tombstone { id: id(2, n), deleted_at: 50 }).collect();

        let import = (0..incoming)
            .map(|n| match n % 4 {
                0 if n % 16 == 0 => Entry { digits: 7, ..named(id(1, n % live.max(1)), n % live.max(1), 200) },
                0 if n % 16 == 4 => {
                    Entry { secret: "KRSXG5CTMVRXEZLU".into(), ..named(id(1, n % live.max(1)), n % live.max(1), 200) }
                }
                0 => named(id(1, n % live.max(1)), n % live.max(1), 200),
                1 => named(id(1, n % live.max(1)), n % live.max(1), 50),
                2 if n % 16 == 2 => named(id(3, n), n % live.max(1), 100),
                2 if n % 16 == 10 => Entry { digits: 8, ..named(id(3, n), n % live.max(1), 100) },
                2 => named(id(2, n % deleted.max(1)), live + incoming + n, 10),
                _ => named(id(4, n), live + n, 100),
            })
            .collect();
        (vault, import)
    }

    #[test]
    fn an_import_looks_each_entry_up_and_compares_none_with_another() {
        for size in [250usize, 1_000, 4_000] {
            let (vault, import) = a_vault_and_an_import(size, size / 4, size);

            let (prepared, steps_to_prepare, compared) = work_done_by(|| prepare_import(&vault, import.clone()));
            // No entry was compared with another — the old merge made
            // `size × size / 2` such comparisons here, each of two strings
            // that agree for their first thirty characters.
            assert_eq!(compared, 0, "{size} entries");
            // And the work is so much per entry: one step to index each
            // live entry, and at most five for each incoming one (it is
            // read as one of the file's entries under its id; it is noted
            // as one of the file's; its id is looked up; the two are set
            // side by side, if it is the same entry or is asked about; and
            // its account and settings are looked up).
            // (An older copy of an entry the file holds twice costs the
            // first of those and no more: it is passed over before
            // anything is looked up.)
            assert!(steps_to_prepare <= vault.entries.len() + 5 * import.len(), "{size} entries: {steps_to_prepare} steps");
            assert!(steps_to_prepare >= vault.entries.len() + import.len(), "{size} entries: {steps_to_prepare} steps");

            let questions = prepared.conflicts().len();
            assert_eq!(questions, size / 8, "one entry in sixteen is asked about by its id, and one by its account");
            let choices = choices_in_turn(questions);
            let ((merged, report), steps_to_apply, compared) =
                work_done_by(|| prepared.apply(&vault, &choices, 1_000).unwrap());
            assert_eq!(compared, 0, "{size} entries");
            // One step to copy each live entry, and at most one for each
            // incoming one: edited, or added. And, because some of them
            // need a new id: one step for each id in use — the vault's,
            // live and deleted, and the file's — to know them, at most one
            // more for each to pass it by, and one for each id given.
            let ids_in_use = vault.entries.len() + vault.tombstones.len() + import.len();
            assert!(
                steps_to_apply <= vault.entries.len() + import.len() + 2 * ids_in_use + import.len(),
                "{size} entries: {steps_to_apply} steps"
            );
            assert!(steps_to_apply >= vault.entries.len(), "{size} entries: {steps_to_apply} steps");

            // It did every kind of thing, and what it did is what the
            // rules say, worked out the long way.
            assert!(report.added > 0 && report.updated > 0 && report.skipped > 0, "{report:?}");
            assert_eq!(report.added + report.updated + report.skipped, import.len());
            assert!(merged.tombstones.len() < vault.tombstones.len(), "some came back");
            let ((scanned, scanned_report, asked_about), _, compared_by_scanning) =
                work_done_by(|| import_by_scanning(&vault, &import, &choices, 1_000));
            assert_eq!((merged, report), (scanned, scanned_report), "{size} entries");
            assert_eq!(prepared.conflicts().iter().map(|c| c.existing_id).collect::<Vec<_>>(), asked_about);
            assert!(compared_by_scanning > size * size / 16, "the long way really is quadratic: {compared_by_scanning}");
        }
    }

    #[test]
    fn an_import_into_a_vault_holding_one_account_thousands_of_times_is_still_one_lookup_an_entry() {
        // A vault can hold any number of entries of one account, and every
        // one of them is an entry of that account for every incoming entry
        // of it. "Has one of them everything this entry has?", "which of
        // them does the file hold itself?" and "which is the first it does
        // not?" are each one lookup all the same — not a walk over the
        // entries of the account, which would make this import quadratic
        // again. Two shapes of file, and for each: twice the entries, twice
        // the work — not four times.
        let one_account = |n: usize, note: String| Entry {
            note: Some(note),
            ..entry(Uuid::from_u128(n as u128), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100)
        };
        let kept = |n: usize| format!("kept beside the others, number {n:08}");
        let a_vault_of = |size: usize| VaultContents::with_entries(Uuid::from_u128(7), (0..size).map(|n| one_account(n, kept(n))).collect());
        let bounded = |size: usize, vault: &VaultContents, import: &[Entry], steps_to_prepare: usize, steps_to_apply: usize| {
            assert!(steps_to_prepare <= vault.entries.len() + 5 * import.len(), "{size} entries: {steps_to_prepare} steps");
            assert!(steps_to_apply <= vault.entries.len() + import.len(), "{size} entries: {steps_to_apply} steps");
        };

        // Every one of the vault's entries is held by the file: the file
        // has each of them again, under another id, and half as many more
        // of the account with notes the vault has not got. Nothing is
        // asked — each of the vault's is the file's own, so the others are
        // the file's other accounts of that name, and come in.
        let all_held = |size: usize| {
            let vault = a_vault_of(size);
            let import: Vec<Entry> = (0..size)
                .map(|n| one_account(size + n, kept(size - 1 - n)))
                .chain((0..size / 2).map(|n| one_account(2 * size + n, format!("not in the vault, number {n:08}"))))
                .collect();

            let (prepared, steps_to_prepare, compared) = work_done_by(|| prepare_import(&vault, import.clone()));
            assert_eq!(compared, 0, "{size} entries");
            assert_eq!(prepared.conflicts(), [], "{size} entries");
            assert_eq!(prepared.forecast(), ImportForecast { added: size / 2, skipped: size }, "{size} entries");
            let ((merged, _), steps_to_apply, compared) = work_done_by(|| prepared.apply(&vault, &[], 1_000).unwrap());
            assert_eq!(compared, 0, "{size} entries");
            assert_eq!(merged.entries.len(), size + size / 2);
            bounded(size, &vault, &import, steps_to_prepare, steps_to_apply);
            steps_to_prepare + steps_to_apply
        };
        let (small, double, fourfold) = (all_held(2_000), all_held(4_000), all_held(8_000));
        assert_eq!(double, 2 * small, "{small} steps for 2,000 entries, {double} for 4,000");
        assert_eq!(fourfold, 4 * small, "{small} steps for 2,000 entries, {fourfold} for 8,000");

        // Half of the vault's entries are held — the file has every second
        // one of them again, the last first — and the other half of the
        // file is the account with notes the vault has not got: each of
        // those is asked about, against the first of the vault's entries
        // that the file does not hold.
        let half_held = |size: usize| {
            let vault = a_vault_of(size);
            let import: Vec<Entry> = (0..size)
                .map(|n| match n % 2 {
                    0 => one_account(size + n, kept(size - 1 - n)),
                    _ => one_account(size + n, format!("not in the vault, number {n:08}")),
                })
                .collect();

            let (prepared, steps_to_prepare, compared) = work_done_by(|| prepare_import(&vault, import.clone()));
            assert_eq!(compared, 0, "{size} entries");
            assert_eq!(prepared.forecast(), ImportForecast { added: 0, skipped: size / 2 }, "{size} entries");
            assert_eq!(prepared.conflicts().len(), size / 2);
            // The file has the vault's odd-numbered entries; the first it
            // has not got is the very first, and every question is about
            // that one and names what the file's entry has that it lacks.
            assert!(prepared.conflicts().iter().all(|c| c.existing_id == vault.entries[0].id && c.differs == [Setting::Note]));

            let choices = choices_in_turn(prepared.conflicts().len());
            let ((merged, report), steps_to_apply, compared) =
                work_done_by(|| prepared.apply(&vault, &choices, 1_000).unwrap());
            assert_eq!(compared, 0, "{size} entries");
            assert_eq!(report.added + report.updated + report.skipped, size);
            assert_eq!(report.updated, 1, "the first 'use the file's' edits it; the others come in beside it");
            assert!(merged.entries.len() > size);
            bounded(size, &vault, &import, steps_to_prepare, steps_to_apply);
            steps_to_prepare + steps_to_apply
        };
        // (Exactly: with these sizes the three answers come round a whole
        // number of times.)
        let (small, double, fourfold) = (half_held(3_000), half_held(6_000), half_held(12_000));
        assert_eq!(double, 2 * small, "{small} steps for 3,000 entries, {double} for 6,000");
        assert_eq!(fourfold, 4 * small, "{small} steps for 3,000 entries, {fourfold} for 12,000");
    }

    #[test]
    fn an_import_whose_every_entry_needs_a_new_id_passes_each_id_in_use_once() {
        // A vault whose ids sit side by side, and a file that uses every
        // one of them for another account: each of the file's entries has
        // to be given a new id, and the nearest free one is past all of
        // the vault's. Looked for afresh from each entry's own id, that
        // is a walk past half the vault for every entry — some sixteen
        // million steps at the largest size here. Counted on from one
        // place, every id in use is passed once.
        for size in [2_000usize, 4_000, 8_000] {
            let id = |n: usize| Uuid::from_u128(0x5000 + n as u128);
            let vault = VaultContents::with_entries(
                Uuid::from_u128(7),
                (0..size).map(|n| entry(id(n), "Here", &format!("account {n}"), "JBSWY3DPEHPK3PXP", 100)).collect(),
            );
            let import: Vec<Entry> =
                (0..size).map(|n| entry(id(n), "Elsewhere", &format!("account {n}"), "KRSXG5CTMVRXEZLU", 200)).collect();

            let prepared = prepare_import(&vault, import.clone());
            assert_eq!(prepared.conflicts(), [], "{size} entries");
            let ((merged, report), steps, _) = work_done_by(|| prepared.apply(&vault, &[], 1_000).unwrap());
            assert_eq!(report, MergeReport { added: size, updated: 0, skipped: 0 }, "{size} entries");
            // Copying the vault, knowing the ids in use, passing the
            // vault's ids by, and giving and adding one for each entry.
            assert!(steps <= 6 * size, "{size} entries: {steps} steps");
            assert!(steps >= 5 * size, "{size} entries: {steps} steps");

            // Every id means one thing: the vault's entries have theirs,
            // and the file's have the numbers after the last of those.
            assert_eq!(merged.entries[..size], vault.entries[..]);
            let given: Vec<Uuid> = merged.entries[size..].iter().map(|e| e.id).collect();
            assert_eq!(given, (size..2 * size).map(id).collect::<Vec<_>>(), "{size} entries");
        }
    }

    #[test]
    fn the_import_cannot_reach_the_entries_except_one_at_a_time() {
        // By construction, not by counting: the lists of entries are
        // private to `merge_state`, which offers no way to walk any of
        // them. These are all the ways in. (Adding one that hands a list
        // out would compile; it would also be the place to look.)
        let alice = Entry { note: Some("mine".to_string()), ..entry(Uuid::from_u128(1), "Example", "alice", "JBSWY3DPEHPK3PXP", 10) };
        let alice_again = Entry { id: Uuid::from_u128(3), digits: 8, ..alice.clone() };
        let bob = entry(Uuid::from_u128(2), "Example", "bob", "KRSXG5CTMVRXEZLU", 30);
        let carol = {
            let mut e = entry(Uuid::from_u128(4), "Example", "carol", "MZXW6YTBOI", 30);
            as_hotp(&mut e, Some(40));
            e
        };
        let existing = [alice.clone(), alice_again.clone(), bob.clone(), carol.clone()];
        let incoming = |change: fn(&mut Entry), of: &Entry| twin(of, change);

        // What the file holds under each of its ids: read one entry at a
        // time, in the file's order, and asked by one lookup. Here one id
        // three times — for `alice`, for `bob`'s secret, and for `alice`
        // again, changed later.
        let shared = Uuid::from_u128(9);
        let under_it =
            [Entry { id: shared, ..alice.clone() }, Entry { id: shared, ..bob.clone() }, Entry { id: shared, updated_at: 99, ..alice.clone() }];
        let mut copies = merge_state::Copies::default();
        for (index, entry) in under_it.iter().enumerate() {
            copies.add(index, entry);
        }
        // Of the two with one secret the newer is the one considered; the
        // one with another secret is another entry, and is considered too.
        assert_eq!([0, 1, 2].map(|index| copies.is_considered(index, &under_it[index])), [false, true, true]);
        // The id is the secret's that the first of them has — `alice`'s,
        // whichever of her copies is considered — and not the other's.
        assert_eq!([0, 1, 2].map(|index| copies.has_its_id(&under_it[index])), [true, false, true]);
        // And an entry of the vault is held by the file as the same entry
        // if the file has its id with its secret.
        assert!(copies.holds(&Entry { id: shared, ..bob.clone() }));
        assert!(!copies.holds(&bob) && !copies.holds(&Entry { id: shared, ..carol.clone() }));

        // What the file holds: noted one entry at a time. Here, the
        // eight-digit `alice` without a note, and `carol` a long way
        // behind.
        let held = [incoming(|e| e.note = None, &alice_again), incoming(|e| e.counter = Some(2), &carol)];
        let mut in_the_file = merge_state::InTheFile::default();
        for entry in &held {
            in_the_file.add(entry);
        }

        // The vault as it was: found by id, and by account and settings.
        // `bob` is in the file being imported by his id, so he is found by
        // it and is not measured against.
        let before = merge_state::Before::of(&existing, |in_the_vault| in_the_vault.id == bob.id, &in_the_file);
        // By its id an entry of the file is the same entry — the same
        // secret — or another one that has that id, or new here.
        use merge_state::ById;
        assert_eq!(before.by_id(&bob), ById::TheSameEntry(2));
        assert_eq!(before.by_id(&Entry { id: bob.id, ..carol.clone() }), ById::AnotherEntry);
        assert_eq!(before.by_id(&incoming(|_| {}, &bob)), ById::NotLive);

        use merge_state::Candidate::{Ask, None as Nothing, NothingToChoose};
        // An entry the vault has everything of: the same; without the
        // note; with a counter that is behind, or level.
        assert_eq!(before.candidate_for(&incoming(|_| {}, &alice)), NothingToChoose);
        assert_eq!(before.candidate_for(&incoming(|e| e.note = None, &alice)), NothingToChoose);
        assert_eq!(before.candidate_for(&incoming(|_| {}, &alice_again)), NothingToChoose);
        assert_eq!(before.candidate_for(&incoming(|e| e.counter = Some(39), &carol)), NothingToChoose);
        assert_eq!(before.candidate_for(&incoming(|_| {}, &carol)), NothingToChoose);
        // One that has something the vault's have not: asked about against
        // the first of its account that the file does not hold — for
        // `alice` that is the first (the file holds the second), and for
        // `carol` there is none (the file holds her), so it simply comes
        // in.
        assert_eq!(before.candidate_for(&incoming(|e| e.digits = 7, &alice_again)), Ask(0));
        assert_eq!(before.candidate_for(&incoming(|e| e.note = Some("theirs".to_string()), &alice)), Ask(0));
        assert_eq!(before.candidate_for(&incoming(|e| e.counter = Some(41), &carol)), Nothing);
        // Another account, or one found by its id: nothing to measure
        // against.
        assert_eq!(before.candidate_for(&incoming(|e| e.account.push('x'), &alice)), Nothing);
        assert_eq!(before.candidate_for(&incoming(|_| {}, &bob)), Nothing);
        let seven = incoming(|e| e.digits = 7, &alice);
        assert_eq!(before.set_beside(0, &seven), (alice.id, alice.code_settings(), vec![Setting::Digits]));

        // The vault as the import leaves it: one entry edited, or added,
        // at a time. No entry is ever put in another's place.
        let mut merged = merge_state::Merged::of(&existing);
        merged.take_settings(0, &seven, &[Setting::Digits], 99);
        merged.add(seven.clone());
        assert_eq!(
            merged.into_entries(),
            vec![Entry { digits: 7, updated_at: 99, ..alice }, alice_again, bob, carol, seven]
        );

        // The ids for entries that cannot come in under their own: one at
        // a time, each one that nothing uses. After 1: 2, 3 and 4 are
        // live and 5 was deleted — 6, and then 7.
        let deleted = [Tombstone { id: Uuid::from_u128(5), deleted_at: 1 }];
        let mut new_ids = merge_state::NewIds::after(Uuid::from_u128(1), &existing, &deleted, &held);
        assert_eq!([new_ids.give(), new_ids.give()], [Uuid::from_u128(6), Uuid::from_u128(7)]);
    }

    #[test]
    fn restoring_an_entry_removes_every_tombstone_it_had() {
        // A vault with two tombstones for one id is a contradiction this
        // crate no longer opens a file into (`settle_ids`), and never
        // makes. Handed one all the same, an import does not leave half of
        // it: the entry that comes back is live and not also deleted.
        let id = Uuid::from_u128(9);
        let mut vault = VaultContents::new(Uuid::new_v4());
        vault.tombstones = vec![
            Tombstone { id, deleted_at: 5 },
            Tombstone { id: Uuid::from_u128(10), deleted_at: 6 },
            Tombstone { id, deleted_at: 7 },
        ];
        let (merged, report) = import_asking_nothing(&vault, &[entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 1)], 100);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(merged.tombstones, vec![Tombstone { id: Uuid::from_u128(10), deleted_at: 6 }]);
        assert_eq!(merged.entries[0].updated_at, 100);
    }

    /// An entry drawn from so few ids, names, secrets, settings and times
    /// that two of them are often the same account, often with nothing to
    /// choose between them, and often not quite.
    fn small_entry() -> impl Strategy<Value = Entry> {
        entry_drawn_from(6, vec!["JBSWY3DPEHPK3PXP", "KRSXG5CTMVRXEZLU"])
    }

    /// An entry drawn from fewer ids still, and from more secrets: of a
    /// handful of them most share an id — with one secret (one entry, held
    /// more than once) and with others (other entries under one id).
    fn entry_sharing_its_id() -> impl Strategy<Value = Entry> {
        entry_drawn_from(3, vec!["JBSWY3DPEHPK3PXP", "KRSXG5CTMVRXEZLU", "MZXW6YTBOI", "ONSWG4TFOQ"])
    }

    /// An entry with one of the first `ids` ids and one of `secrets`.
    fn entry_drawn_from(ids: u128, secrets: Vec<&'static str>) -> impl Strategy<Value = Entry> {
        // (An issuer may be absent or empty, and an account name empty.)
        let names = (proptest::option::of("[AB]?"), "[xy]?", proptest::sample::select(secrets));
        let settings = (
            proptest::bool::weighted(0.3),
            proptest::sample::select(vec![6u32, 6, 8]),
            proptest::sample::select(vec![None, Some(30u64), Some(60)]),
            proptest::sample::select(vec![None, Some(0u64), Some(3), Some(5)]),
            proptest::sample::select(vec![None, None, Some(""), Some("n"), Some("m")]),
        );
        (0u128..ids, names, settings, 0i64..6).prop_map(
            |(id, (issuer, account, secret), (hotp, digits, period, counter, note), updated_at)| {
                let mut e = entry(Uuid::from_u128(id), "", &account, secret, updated_at);
                e.issuer = issuer;
                e.entry_type = if hotp { EntryType::Hotp } else { EntryType::Totp };
                e.digits = digits;
                e.period = period;
                e.counter = counter;
                e.note = note.map(str::to_string);
                e
            },
        )
    }

    fn any_choice() -> impl Strategy<Value = ConflictChoice> {
        proptest::sample::select(vec![ConflictChoice::KeepExisting, ConflictChoice::UseIncoming, ConflictChoice::KeepBoth])
    }

    /// A file imported, and then imported again into the vault as the
    /// first import left it: the second time it asks nothing and changes
    /// nothing. `incoming` says of each entry whether its id is to be one
    /// that was deleted here.
    fn a_file_imported_again_changes_nothing(
        live: Vec<Entry>,
        deleted: BTreeSet<u128>,
        incoming: Vec<(Entry, bool)>,
        answers: Vec<ConflictChoice>,
        from_another_app: bool,
        now: i64,
    ) -> Result<(), proptest::test_runner::TestCaseError> {
        // A vault as this crate opens one: every id on one live entry
        // (0 to 6) or one tombstone (10 to 13).
        let live: Vec<Entry> =
            live.into_iter().enumerate().map(|(index, entry)| Entry { id: Uuid::from_u128(index as u128), ..entry }).collect();
        let mut vault = VaultContents::with_entries(Uuid::from_u128(77), live);
        vault.tombstones = deleted.into_iter().map(|id| Tombstone { id: Uuid::from_u128(id), deleted_at: 3 }).collect();

        // The file. A backup's ids are whatever they are: live here
        // (0 to 5), deleted here (some, 10 to 13), twice in the file,
        // or new. Another app's are new at every reading.
        let read = |reading: u128| -> Vec<Entry> {
            incoming
                .iter()
                .enumerate()
                .map(|(index, (entry, was_deleted_here))| {
                    let id = if from_another_app {
                        1_000 * reading + index as u128
                    } else if *was_deleted_here {
                        10 + entry.id.as_u128() % 4
                    } else {
                        entry.id.as_u128()
                    };
                    Entry { id: Uuid::from_u128(id), ..entry.clone() }
                })
                .collect()
        };

        let first = prepare_import(&vault, read(1));
        let asked = first.conflicts().len();
        let (merged, _) = first.apply(&vault, &answers[..asked], now).unwrap();

        let again = prepare_import(&merged, read(2));
        proptest::prop_assert_eq!(again.conflicts(), [], "asked the first time: {}", asked);
        proptest::prop_assert_eq!(again.forecast(), ImportForecast { added: 0, skipped: incoming.len() });
        let (unchanged, report) = again.apply(&merged, &[], now).unwrap();
        proptest::prop_assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: incoming.len() });
        proptest::prop_assert_eq!(unchanged, merged);
        Ok(())
    }

    /// What is held of every import, whatever is imported into whatever and
    /// whatever is answered: the outcome is the one the rules give when
    /// they are worked out the long way — the same questions, the same
    /// vault, entry for entry and in the same order, and the same counts —
    /// and with it everything an import promises: it deletes nothing,
    /// changes nothing without an answer, uses no id twice, and loses no
    /// secret the file holds.
    fn an_import_is_what_the_rules_say(
        live: Vec<Entry>,
        deleted: BTreeMap<u128, i64>,
        incoming: Vec<Entry>,
        answers: Vec<ConflictChoice>,
        now: i64,
    ) -> Result<(), proptest::test_runner::TestCaseError> {
        let mut vault = VaultContents::with_entries(Uuid::from_u128(77), live);
        vault.tombstones = deleted.into_iter().map(|(id, deleted_at)| Tombstone { id: Uuid::from_u128(id), deleted_at }).collect();
        vault.carried.payload_fields.insert("later".to_string(), serde_json::json!(1));

        let prepared = prepare_import(&vault, incoming.clone());
        let choices = &answers[..prepared.conflicts().len()];
        let (merged, report) = prepared.apply(&vault, choices, now).unwrap();

        let (scanned, scanned_report, asked_about) = import_by_scanning(&vault, &incoming, choices, now);
        proptest::prop_assert_eq!(prepared.conflicts().iter().map(|c| c.existing_id).collect::<Vec<_>>(), asked_about);
        proptest::prop_assert_eq!((&merged, report), (&scanned, scanned_report));

        // Every question names what the file's entry offers, and there
        // is always something: it is never asked for nothing.
        for conflict in prepared.conflicts() {
            // (By its place, not its id: the vaults drawn here may hold
            // an id twice, which no vault this crate opens does.)
            let in_the_vault = &vault.entries[conflict.position];
            let in_the_file = prepared.incoming_of(conflict);
            proptest::prop_assert_eq!(in_the_vault.id, conflict.existing_id);
            proptest::prop_assert!(!conflict.differs.is_empty());
            proptest::prop_assert!(!nothing_to_choose(in_the_vault, in_the_file));
            proptest::prop_assert_eq!((conflict.existing, conflict.incoming), (in_the_vault.code_settings(), in_the_file.code_settings()));
        }

        // Every entry of the file is accounted for, once.
        proptest::prop_assert_eq!(report.added + report.updated + report.skipped, incoming.len());
        // With nothing to ask, what was forecast is what happened; with
        // something, the forecast is the part no answer changes.
        let forecast = prepared.forecast();
        proptest::prop_assert_eq!(
            forecast.added + forecast.skipped + prepared.conflicts().len(),
            incoming.len()
        );
        proptest::prop_assert!(report.added >= forecast.added && report.skipped >= forecast.skipped);
        // Nothing in the vault changes without an answer: as many
        // entries were edited, at most, as there were questions.
        proptest::prop_assert!(report.updated <= prepared.conflicts().len());

        // An import never deletes: every id that was live is live, in
        // the place it had, and the only markers gone are those of
        // entries that came back.
        proptest::prop_assert_eq!(&ids_of(&merged)[..vault.entries.len()], &ids_of(&vault)[..]);
        let live_now: HashSet<Uuid> = merged.entries.iter().map(|e| e.id).collect();
        for tombstone in &vault.tombstones {
            proptest::prop_assert!(merged.tombstones.contains(tombstone) || live_now.contains(&tombstone.id));
        }
        proptest::prop_assert!(merged.tombstones.iter().all(|t| vault.tombstones.contains(t)));
        // And it adds no id twice: an id is live as often as it was, or
        // once.
        let times = |entries: &[Entry], id: Uuid| entries.iter().filter(|e| e.id == id).count();
        for id in &live_now {
            proptest::prop_assert_eq!(times(&merged.entries, *id), times(&vault.entries, *id).max(1));
        }
        // What it does not touch, it does not touch.
        proptest::prop_assert_eq!((merged.vault_id, &merged.carried), (vault.vault_id, &vault.carried));
        // Nothing an import does — no rule and no answer — takes a
        // secret out of the vault, or brings a star, a place in the
        // list, a date of creation or an unknown field from the file
        // to an entry the vault had; and none winds an HOTP counter
        // back. A name changes only on an entry the file holds as the
        // same entry: under its id, with its secret.
        for (position, (before, after)) in vault.entries.iter().zip(&merged.entries).enumerate() {
            proptest::prop_assert_eq!(
                (after.id, &after.secret, after.favorite, after.sort, after.created_at, &after.ext),
                (before.id, &before.secret, before.favorite, before.sort, before.created_at, &before.ext)
            );
            if before.entry_type == EntryType::Hotp && after.entry_type == EntryType::Hotp {
                proptest::prop_assert!(after.counter.unwrap_or(0) >= before.counter.unwrap_or(0));
            }
            let found_by_its_id = vault.entries.iter().position(|e| e.id == before.id) == Some(position);
            let is_in_the_file =
                found_by_its_id && incoming.iter().any(|in_the_file| in_the_file.id == before.id && in_the_file.secret == before.secret);
            if !is_in_the_file {
                proptest::prop_assert_eq!((&after.issuer, &after.account), (&before.issuer, &before.account));
            }
        }
        // And nothing of the vault changes without an answer: with no
        // question, every entry it had is as it was.
        if prepared.conflicts().is_empty() {
            proptest::prop_assert_eq!(&merged.entries[..vault.entries.len()], &vault.entries[..]);
        }

        // "Keep the vault's" for every question: none of the entries
        // asked about has changed in any way, and none of the file's
        // entries that were asked about is in the vault.
        let keep_all = vec![ConflictChoice::KeepExisting; prepared.conflicts().len()];
        let (kept, kept_report) = prepared.apply(&vault, &keep_all, now).unwrap();
        proptest::prop_assert_eq!(kept_report.skipped, forecast.skipped + prepared.conflicts().len());
        proptest::prop_assert_eq!((kept_report.added, kept_report.updated), (forecast.added, 0));
        // The vault's entries are all as they were, and what came in
        // is what was forecast and nothing that was asked about.
        proptest::prop_assert_eq!(&kept.entries[..vault.entries.len()], &vault.entries[..]);
        proptest::prop_assert_eq!(kept.entries.len(), vault.entries.len() + forecast.added);

        // No secret of the file is lost. Every one of them is the secret
        // of an entry of the vault afterwards, whatever was answered —
        // also a secret the file holds under an id it uses for another
        // account. (Where the vault already had the account, or the answer
        // was "keep the vault's", the entry that has it is the vault's
        // own: nothing takes a secret out of the vault.)
        for in_the_file in &incoming {
            proptest::prop_assert!(merged.entries.iter().any(|e| e.secret == in_the_file.secret));
        }
        // And none without its account. An entry of the file that is
        // considered — the newest with its id and its secret, and of
        // equals the first — is in the vault afterwards as the file has
        // it, under some id, unless the vault already had it: as the same
        // entry (its id and secret) or as the same account (its secret,
        // issuer and account name). There is no third way for it to stay
        // out: an entry that is asked about, whatever is answered, is one
        // the vault had.
        let considered = |index: usize| {
            let this = &incoming[index];
            !incoming.iter().enumerate().any(|(other, copy)| {
                copy.id == this.id
                    && copy.secret == this.secret
                    && (copy.updated_at > this.updated_at || (copy.updated_at == this.updated_at && other < index))
            })
        };
        let the_vault_had = |in_the_file: &Entry| {
            vault.entries.iter().any(|e| {
                e.secret == in_the_file.secret
                    && (e.id == in_the_file.id || (e.issuer == in_the_file.issuer && e.account == in_the_file.account))
            })
        };
        // (Under whichever id, and re-dated if it was restored.)
        let apart_from_its_id_and_date = |e: &Entry| Entry { id: Uuid::nil(), updated_at: 0, ..e.clone() };
        let has_to_come_in: Vec<Entry> = incoming
            .iter()
            .enumerate()
            .filter(|(index, in_the_file)| considered(*index) && !the_vault_had(in_the_file))
            .map(|(_, in_the_file)| apart_from_its_id_and_date(in_the_file))
            .collect();
        let came_in: Vec<Entry> = merged.entries[vault.entries.len()..].iter().map(apart_from_its_id_and_date).collect();
        for entry in &has_to_come_in {
            let times = |entries: &[Entry]| entries.iter().filter(|e| *e == entry).count();
            proptest::prop_assert!(times(&came_in) >= times(&has_to_come_in), "an entry of the file is missing from the vault");
        }
        // Each id the file uses comes in on one entry at most: an id that
        // was not live is live once, on the entry whose secret the file's
        // first entry with that id has.
        for (index, in_the_file) in incoming.iter().enumerate() {
            let was_live = vault.entries.iter().any(|e| e.id == in_the_file.id);
            let first_with_its_id = incoming.iter().position(|e| e.id == in_the_file.id) == Some(index);
            if !was_live && first_with_its_id {
                for now_live in merged.entries.iter().filter(|e| e.id == in_the_file.id) {
                    proptest::prop_assert_eq!(&now_live.secret, &in_the_file.secret);
                }
            }
        }
        Ok(())
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4000))]

        /// Whatever is imported into whatever, and whatever is answered,
        /// the outcome is the one the rules give when they are worked out
        /// the long way: the same questions, the same vault — entry for
        /// entry and in the same order — and the same counts. The ids,
        /// accounts, settings and times are drawn from so few that every
        /// rule, and every way two rules can meet, comes up: the same id
        /// live twice, an id live and deleted, the same id or the same
        /// account twice in one file, a replaced entry changing which
        /// account it is, a vault entry the file holds, a counter behind
        /// and ahead, a note on one side only, several questions about one
        /// vault entry.
        #[test]
        fn an_import_has_the_outcome_the_rules_give_when_every_entry_is_compared_with_every_other(
            live in proptest::collection::vec(small_entry(), 0..7),
            deleted in proptest::collection::btree_map(0u128..8, 0i64..6, 0..4),
            incoming in proptest::collection::vec(small_entry(), 0..9),
            answers in proptest::collection::vec(any_choice(), 9),
            now in 0i64..8,
        ) {
            an_import_is_what_the_rules_say(live, deleted, incoming, answers, now)?;
        }

        /// The same of a file that holds its ids many times over (owner's
        /// decision of 2026-12-13): three ids and four secrets between a
        /// dozen entries, so that most of them share an id — with one
        /// secret, where the newest stands, and with others, where every
        /// one is another account and all but one of them need a new id —
        /// into a vault where those ids are live, deleted, or neither.
        #[test]
        fn an_import_of_a_file_that_holds_its_ids_many_times_over_has_that_outcome_and_loses_no_secret(
            live in proptest::collection::vec(entry_sharing_its_id(), 0..5),
            deleted in proptest::collection::btree_map(0u128..5, 0i64..6, 0..3),
            incoming in proptest::collection::vec(entry_sharing_its_id(), 0..13),
            answers in proptest::collection::vec(any_choice(), 13),
            now in 0i64..8,
        ) {
            an_import_is_what_the_rules_say(live, deleted, incoming, answers, now)?;
        }

        /// Into an empty vault, every entry of a file comes in, exactly as
        /// the file has it and in the file's order, and nothing is asked —
        /// however many of them are the same account, with the same
        /// settings or with others. (Each has an id of its own, as in
        /// every file this app writes and every file an importer reads.)
        #[test]
        fn an_import_into_an_empty_vault_brings_in_every_entry_of_the_file(
            entries in proptest::collection::vec(small_entry(), 0..12),
            now in 0i64..8,
        ) {
            let file: Vec<Entry> = entries
                .into_iter()
                .enumerate()
                .map(|(index, entry)| Entry { id: Uuid::from_u128(1_000 + index as u128), ..entry })
                .collect();
            let empty = VaultContents::new(Uuid::from_u128(77));

            let prepared = prepare_import(&empty, file.clone());
            proptest::prop_assert_eq!(prepared.conflicts(), []);
            let (merged, report) = prepared.apply(&empty, &[], now).unwrap();
            proptest::prop_assert_eq!(report, MergeReport { added: file.len(), updated: 0, skipped: 0 });
            proptest::prop_assert_eq!(&merged.entries, &file);

            // And the same file again, into the vault it has just filled,
            // changes nothing and asks nothing: every entry is there under
            // its id.
            let again = prepare_import(&merged, file.clone());
            proptest::prop_assert_eq!(again.conflicts(), []);
            proptest::prop_assert_eq!(again.apply(&merged, &[], now).unwrap().0, merged.clone());

            // So does a copy of it from an app that gives every entry a new
            // id, as every third-party importer does: each is an account
            // the vault has exactly.
            let renumbered: Vec<Entry> =
                file.iter().enumerate().map(|(index, entry)| Entry { id: Uuid::from_u128(2_000 + index as u128), ..entry.clone() }).collect();
            let from_another_app = prepare_import(&merged, renumbered.clone());
            proptest::prop_assert_eq!(from_another_app.conflicts(), []);
            let (unchanged, report) = from_another_app.apply(&merged, &[], now).unwrap();
            proptest::prop_assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: file.len() });
            proptest::prop_assert_eq!(&unchanged, &merged);

            // And so does that copy after the vault's entries have been
            // used and annotated: every HOTP counter moved on, every entry
            // given a note where it had none. The file has nothing they
            // lack.
            let mut used = merged.clone();
            for entry in &mut used.entries {
                entry.counter = entry.counter.map(|counter| counter + 4);
                if entry.entry_type == EntryType::Hotp && entry.counter.is_none() {
                    entry.counter = Some(4);
                }
                if entry.note.as_deref().unwrap_or("").is_empty() {
                    entry.note = Some("added on the phone".to_string());
                }
            }
            let after_use = prepare_import(&used, renumbered);
            proptest::prop_assert_eq!(after_use.conflicts(), []);
            proptest::prop_assert_eq!(after_use.apply(&used, &[], now).unwrap().0, used);
        }

        /// A file imported a second time, into the vault as the first
        /// import left it, asks nothing and changes nothing — whatever
        /// the vault held before, and whatever was answered the first
        /// time other than "keep the vault's" (which leaves the question
        /// standing, to be asked again). Both for a file whose ids mean
        /// something here — a backup, imported again as it is — and for
        /// another app's, whose entries get new ids at every reading.
        ///
        /// It is the vault *as the import left it*: `FORMAT.md` §6 rule 4
        /// says what an edit in between does, and a test above holds it.
        #[test]
        fn a_file_imported_again_into_the_vault_as_the_import_left_it_asks_nothing_and_changes_nothing(
            live in proptest::collection::vec(small_entry(), 0..7),
            deleted in proptest::collection::btree_set(10u128..14, 0..3),
            incoming in proptest::collection::vec((small_entry(), proptest::bool::weighted(0.2)), 0..9),
            answers in proptest::collection::vec(proptest::sample::select(vec![ConflictChoice::UseIncoming, ConflictChoice::KeepBoth]), 9),
            from_another_app in proptest::bool::ANY,
            now in 0i64..8,
        ) {
            a_file_imported_again_changes_nothing(live, deleted, incoming, answers, from_another_app, now)?;
        }

        /// So does a file that holds its ids many times over, with one
        /// secret and with several: the entries that came in under new
        /// ids the first time are accounts the vault has the second time.
        #[test]
        fn a_file_that_holds_its_ids_many_times_over_imported_again_asks_nothing_and_changes_nothing(
            live in proptest::collection::vec(entry_sharing_its_id(), 0..5),
            deleted in proptest::collection::btree_set(10u128..14, 0..3),
            incoming in proptest::collection::vec((entry_sharing_its_id(), proptest::bool::weighted(0.3)), 0..13),
            answers in proptest::collection::vec(proptest::sample::select(vec![ConflictChoice::UseIncoming, ConflictChoice::KeepBoth]), 13),
            now in 0i64..8,
        ) {
            a_file_imported_again_changes_nothing(live, deleted, incoming, answers, false, now)?;
        }

        /// Into an empty vault, a file that holds its ids many times over
        /// brings in one entry for each secret it holds under each id —
        /// the newest of its entries with both — and so every secret it
        /// holds; each id it uses is on one entry, the one with the secret
        /// of its first entry with that id.
        #[test]
        fn an_import_into_an_empty_vault_brings_in_every_secret_a_file_holds_under_every_one_of_its_ids(
            entries in proptest::collection::vec(entry_sharing_its_id(), 0..14),
            now in 0i64..8,
        ) {
            let empty = VaultContents::new(Uuid::from_u128(77));
            let prepared = prepare_import(&empty, entries.clone());
            proptest::prop_assert_eq!(prepared.conflicts(), []);
            let (merged, report) = prepared.apply(&empty, &[], now).unwrap();

            // One entry for each id and secret the file has together; the
            // other copies are skipped, and nothing else is.
            let held: BTreeSet<(Uuid, &str)> = entries.iter().map(|e| (e.id, e.secret.expose().as_str())).collect();
            proptest::prop_assert_eq!(report, MergeReport { added: held.len(), updated: 0, skipped: entries.len() - held.len() });
            proptest::prop_assert_eq!(merged.entries.len(), held.len());
            for (id, secret) in &held {
                // The newest of the file's entries with both, and of
                // equals the first: in the vault whole, under some id.
                let newest = entries
                    .iter()
                    .filter(|e| e.id == *id && e.secret.expose() == secret)
                    .fold(None::<&Entry>, |newest, e| match newest {
                        Some(newest) if newest.updated_at >= e.updated_at => Some(newest),
                        _ => Some(e),
                    })
                    .expect("one entry has both");
                let under_this_id = |e: &Entry| Entry { id: *id, ..e.clone() };
                proptest::prop_assert!(merged.entries.iter().any(|e| under_this_id(e) == *newest));
            }
            // Every id means one thing, and each of the file's is on the
            // entry the file's order gives it to.
            let ids: BTreeSet<Uuid> = merged.entries.iter().map(|e| e.id).collect();
            proptest::prop_assert_eq!(ids.len(), merged.entries.len());
            for in_the_file in &entries {
                let first = entries.iter().find(|e| e.id == in_the_file.id).expect("the entry itself");
                let with_its_id = merged.entries.iter().find(|e| e.id == in_the_file.id).expect("an id of the file comes in");
                proptest::prop_assert_eq!(&with_its_id.secret, &first.secret);
            }

            // The same file again, into the vault it has just filled,
            // asks nothing and changes nothing.
            let again = prepare_import(&merged, entries.clone());
            proptest::prop_assert_eq!(again.conflicts(), []);
            let (unchanged, again_report) = again.apply(&merged, &[], now).unwrap();
            proptest::prop_assert_eq!(again_report, MergeReport { added: 0, updated: 0, skipped: entries.len() });
            proptest::prop_assert_eq!(unchanged, merged);
        }

        /// What the file's entry is said to offer is exactly where the rule
        /// finds something to choose; a question arises exactly then; and
        /// "use the file's" changes exactly what the question showed — each
        /// setting named, no setting not named, and nothing that is not a
        /// setting — after which there is nothing left to choose.
        #[test]
        fn using_the_files_changes_exactly_what_the_question_showed_as_differing(
            a in small_entry(),
            b in small_entry(),
            the_same_entry in proptest::bool::ANY,
            now in 0i64..8,
        ) {
            // `a` in the vault, as a vault entry is: placed, starred,
            // carrying a field from a later version.
            let mut in_the_vault = a;
            in_the_vault.favorite = true;
            in_the_vault.sort = 7;
            in_the_vault.ext.insert("later".to_string(), serde_json::json!({ "kept": [1, 2] }));
            // `b` in the file, as one of the two kinds of pair: the same
            // entry — under the vault entry's id, with its secret, and
            // whatever names `b` has — or the same account under another
            // id.
            let in_the_file = if the_same_entry {
                Entry { id: in_the_vault.id, secret: in_the_vault.secret.clone(), created_at: 3, ..b }
            } else {
                Entry {
                    id: Uuid::from_u128(99),
                    issuer: in_the_vault.issuer.clone(),
                    account: in_the_vault.account.clone(),
                    secret: in_the_vault.secret.clone(),
                    created_at: 3,
                    ..b
                }
            };

            let offered = offered_by_the_file(&in_the_vault, &in_the_file);
            proptest::prop_assert_eq!(offered.is_empty(), nothing_to_choose(&in_the_vault, &in_the_file));

            let vault = VaultContents::with_entries(Uuid::from_u128(77), vec![in_the_vault.clone()]);
            let prepared = prepare_import(&vault, vec![in_the_file.clone()]);
            proptest::prop_assert_eq!(prepared.conflicts().is_empty(), offered.is_empty());
            let Some(conflict) = prepared.conflicts().first() else {
                // Nothing to choose: skipped, and the vault is as it was.
                proptest::prop_assert_eq!(prepared.apply(&vault, &[], now).unwrap().0, vault);
                return Ok(());
            };
            proptest::prop_assert_eq!(&conflict.differs, &offered);

            let (merged, report) = prepared.apply(&vault, &[ConflictChoice::UseIncoming], now).unwrap();
            proptest::prop_assert_eq!(report, MergeReport { added: 0, updated: 1, skipped: 0 });
            proptest::prop_assert_eq!(merged.entries.len(), 1);
            let after = &merged.entries[0];
            proptest::prop_assert_eq!(after, &edited_from_the_file(&in_the_vault, &in_the_file, now));

            // Each setting, as the app reads it: changed exactly if it was
            // named.
            let (was, is) = (in_the_vault.code_settings(), after.code_settings());
            let note = |e: &Entry| e.note.clone().unwrap_or_default();
            let changed = [
                (Setting::Issuer, in_the_vault.issuer != after.issuer),
                (Setting::Account, in_the_vault.account != after.account),
                (Setting::Type, was.entry_type != is.entry_type),
                (Setting::Algorithm, was.algorithm != is.algorithm),
                (Setting::Digits, was.digits != is.digits),
                (Setting::Period, was.period != is.period),
                (Setting::Counter, was.counter != is.counter),
                (Setting::Note, note(&in_the_vault) != note(after)),
            ];
            for (setting, changed) in changed {
                proptest::prop_assert_eq!(changed, offered.contains(&setting), "{:?}", setting);
            }
            // A setting that was not named is not rewritten either: it is
            // spelled as the vault spelled it.
            if !offered.contains(&Setting::Period) {
                proptest::prop_assert_eq!(after.period, in_the_vault.period);
            }
            if !offered.contains(&Setting::Counter) {
                proptest::prop_assert_eq!(after.counter, in_the_vault.counter);
            }
            if !offered.contains(&Setting::Note) {
                proptest::prop_assert_eq!(&after.note, &in_the_vault.note);
            }
            // A counter is never wound back.
            if was.entry_type == EntryType::Hotp && is.entry_type == EntryType::Hotp {
                proptest::prop_assert!(is.counter >= was.counter);
            }
            // Nothing that is not a setting is touched — and nothing of the
            // file's entry that is not a setting is taken.
            proptest::prop_assert_eq!(
                (after.id, &after.secret, after.favorite, after.sort, after.created_at, &after.ext),
                (in_the_vault.id, &in_the_vault.secret, true, 7, in_the_vault.created_at, &in_the_vault.ext)
            );
            // A name is offered only between two copies of one entry.
            if !the_same_entry {
                proptest::prop_assert!(!offered.contains(&Setting::Issuer) && !offered.contains(&Setting::Account));
            }
            proptest::prop_assert_eq!(after.updated_at, now);

            // And then there is nothing left to choose: the same file again
            // is skipped.
            proptest::prop_assert_eq!(offered_by_the_file(after, &in_the_file), []);
            let again = prepare_import(&merged, vec![in_the_file]);
            proptest::prop_assert_eq!(again.conflicts(), []);
            proptest::prop_assert_eq!(again.forecast(), ImportForecast { added: 0, skipped: 1 });
        }
    }

    // ---- 3 and 4. What is read back is compared entry for entry ------------

    #[test]
    fn entries_read_back_as_meant_only_when_every_field_of_every_entry_is_the_same() {
        let mut second = fully_populated_entry();
        second.id = Uuid::new_v4();
        second.entry_type = EntryType::Hotp;
        second.period = None;
        second.counter = Some(7);
        let mut meant = vec![fully_populated_entry(), second];
        for entry in &mut meant {
            entry.ext.insert("future_field".to_string(), serde_json::json!({ "kept": [1, 2.5, null] }));
        }
        assert!(entries_read_back_as_meant(&meant.clone(), &meant));
        assert!(entries_read_back_as_meant(&[], &[]));

        // One more, one fewer, or the same two the other way round.
        assert!(!entries_read_back_as_meant(&meant[..1], &meant));
        assert!(!entries_read_back_as_meant(&[meant.clone(), meant.clone()].concat(), &meant));
        assert!(!entries_read_back_as_meant(&[meant[1].clone(), meant[0].clone()], &meant));

        // Each field, changed on its own in either entry.
        type Change = (&'static str, Box<dyn Fn(&mut Entry)>);
        let changes: Vec<Change> = vec![
            ("id", Box::new(|e| e.id = Uuid::new_v4())),
            ("type", Box::new(|e| e.entry_type = if e.entry_type == EntryType::Totp { EntryType::Hotp } else { EntryType::Totp })),
            ("issuer", Box::new(|e| e.issuer = Some("Another".to_string()))),
            ("issuer gone", Box::new(|e| e.issuer = None)),
            ("account", Box::new(|e| e.account.push('x'))),
            ("secret", Box::new(|e| e.secret = "KRSXG5CTMVRXEZLU".into())),
            ("algorithm", Box::new(|e| e.algorithm = Algorithm::Sha512)),
            ("digits", Box::new(|e| e.digits = 7)),
            ("period", Box::new(|e| e.period = Some(e.period.unwrap_or(30) + 1))),
            ("counter", Box::new(|e| e.counter = Some(e.counter.unwrap_or(0) + 1))),
            ("note", Box::new(|e| e.note = Some("another note".to_string()))),
            ("favorite", Box::new(|e| e.favorite = !e.favorite)),
            ("sort", Box::new(|e| e.sort += 1)),
            ("created_at", Box::new(|e| e.created_at += 1)),
            ("updated_at", Box::new(|e| e.updated_at += 1)),
            ("an unknown field more", Box::new(|e| { e.ext.insert("later".to_string(), serde_json::json!(1)); })),
            ("an unknown field changed", Box::new(|e| { e.ext.insert("future_field".to_string(), serde_json::json!("changed")); })),
            ("the unknown fields gone", Box::new(|e| e.ext.clear())),
        ];
        for (what, change) in &changes {
            for which in 0..meant.len() {
                let mut read_back = meant.clone();
                change(&mut read_back[which]);
                assert_ne!(read_back, meant, "{what}: the change changes something");
                assert!(!entries_read_back_as_meant(&read_back, &meant), "{what}, entry {which}");
                assert!(!entries_read_back_as_meant(&meant, &read_back), "{what}, entry {which}, the other way");
            }
        }

        // The one difference that is expected: an unknown field named like
        // one of an entry's own is never written, so it is not read back.
        let mut with_a_reserved_key = meant.clone();
        with_a_reserved_key[0].ext.insert("secret".to_string(), serde_json::json!("not written"));
        with_a_reserved_key[0].ext.insert("deleted_at".to_string(), serde_json::json!(5));
        assert!(entries_read_back_as_meant(&meant, &with_a_reserved_key));
        assert!(!entries_read_back_as_meant(&with_a_reserved_key, &meant), "but one that was read back was written");
    }

    /// An export key made the cheap way, for the tests of what is done with
    /// one.
    fn export_key() -> ExportKey {
        ExportKey::derive_with(PASSPHRASE, FAST).unwrap()
    }

    /// Runs `action` with `tamper` applied to every export between its
    /// sealing and its read-back.
    fn with_exports_tampered_by<R>(tamper: impl Fn(Vec<u8>) -> Vec<u8> + 'static, action: impl FnOnce() -> R) -> R {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                EXPORT_TAMPER.with(|slot| slot.borrow_mut().take());
            }
        }
        EXPORT_TAMPER.with(|slot| *slot.borrow_mut() = Some(Box::new(tamper)));
        let _restore = Restore;
        action()
    }

    #[test]
    fn an_export_is_read_back_before_it_is_returned_and_one_that_does_not_read_back_is_an_error() {
        let failed = Err(VaultError::Malformed(EXPORT_VERIFICATION_FAILED.to_string()));
        let mut contents = VaultContents::with_entries(Uuid::new_v4(), many_entries(3));
        contents.entries[1].ext.insert("later_field".to_string(), serde_json::json!({ "n": 1 }));
        contents.carried.payload_fields.insert("later_payload_field".to_string(), serde_json::json!([1, 2]));
        contents.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 9 });

        // Untouched, it reads back, and is the file a reader opens.
        let export = export_key().seal(&contents).unwrap();
        assert_eq!(open_vault_with_passphrase(&export, PASSPHRASE).unwrap().entries, contents.entries);

        // Damaged between the sealing and the read-back — which is where a
        // fault in the sealing would show — no file comes back. One byte of
        // the payload, of the nonce, of the slot; a field added at the top;
        // the file cut short; the file replaced by another vault's.
        let edit = |change: fn(&mut JsonValue)| {
            move |sealed: Vec<u8>| {
                let mut file: JsonValue = serde_json::from_slice(&sealed).unwrap();
                change(&mut file);
                serde_json::to_vec(&file).unwrap()
            }
        };
        let flip_first = |text: &mut JsonValue| {
            let old = text.as_str().unwrap().to_string();
            let flipped = if old.starts_with('A') { 'B' } else { 'A' };
            *text = JsonValue::String(format!("{flipped}{}", &old[1..]));
        };
        let tampers: Vec<(&str, Tamper)> = vec![
            ("a byte of the payload", Box::new(edit(|file| { let old = file["payload"].as_str().unwrap().to_string(); file["payload"] = JsonValue::String(format!("{}{}", if old.starts_with('A') { 'B' } else { 'A' }, &old[1..])); }))),
            ("a byte of the nonce", Box::new(edit(|file| { let old = file["nonce"].as_str().unwrap().to_string(); file["nonce"] = JsonValue::String(format!("{}{}", if old.starts_with('A') { 'B' } else { 'A' }, &old[1..])); }))),
            ("the slot's salt", Box::new(edit(|file| { file["slots"][0]["salt"] = serde_json::json!("AAAAAAAAAAAAAAAAAAAAAA=="); }))),
            ("the slot's parameters", Box::new(edit(|file| { file["slots"][0]["t"] = serde_json::json!(2); }))),
            ("a second slot", Box::new(edit(|file| { let slot = file["slots"][0].clone(); file["slots"].as_array_mut().unwrap().push(slot); }))),
            ("no slot", Box::new(edit(|file| { file["slots"] = serde_json::json!([]); }))),
            ("a field at the top", Box::new(edit(|file| { file["later_top_level"] = serde_json::json!(true); }))),
            ("the vault id", Box::new(edit(|file| { file["vault_id"] = serde_json::json!(Uuid::new_v4()); }))),
            ("cut short", Box::new(|sealed: Vec<u8>| sealed[..sealed.len() / 2].to_vec())),
            ("not a file at all", Box::new(|_| b"not a vault".to_vec())),
        ];
        let _ = flip_first;
        for (what, tamper) in tampers {
            let result = with_exports_tampered_by(tamper, || export_key().seal(&contents));
            assert_eq!(result, failed, "{what}");
        }

        // The public function goes the same way.
        let result = with_exports_tampered_by(|sealed| sealed[..10].to_vec(), || seal_export(&contents, PASSPHRASE, FAST));
        assert_eq!(result, failed);
        // And with nothing in the way, it is as it was.
        assert!(seal_export(&contents, PASSPHRASE, FAST).is_ok());
    }

    #[test]
    fn an_export_whose_slot_wraps_some_other_key_than_its_payloads_is_not_returned() {
        // The fault a read-back under the export's own key would not see:
        // the payload is fine, the slot is fine, and the slot's key is not
        // the payload's. Nobody could open that file with the passphrase.
        // The read-back unwraps the key *from the slot in the file* and
        // opens the payload with that.
        let contents = VaultContents::with_entries(Uuid::new_v4(), many_entries(2));
        let right = export_key();
        let wrong = export_key();
        let crossed = ExportKey { key: right.key.clone(), slot: wrong.slot.clone(), wrapping_key: wrong.wrapping_key };
        assert_eq!(crossed.seal(&contents), Err(VaultError::Malformed(EXPORT_VERIFICATION_FAILED.to_string())));

        // Nor one whose slot was derived from a different passphrase than
        // the wrapping key that is checked against it.
        let other_passphrase = ExportKey::derive_with("another passphrase entirely", FAST).unwrap();
        let mismatched = ExportKey { key: right.key.clone(), slot: right.slot.clone(), wrapping_key: other_passphrase.wrapping_key };
        assert_eq!(mismatched.seal(&contents), Err(VaultError::Malformed(EXPORT_VERIFICATION_FAILED.to_string())));

        // The key that was really made reads back.
        assert!(right.seal(&contents).is_ok());
    }

    #[test]
    fn the_read_back_of_an_export_compares_what_is_in_it_with_what_was_meant() {
        let failed = Err(VaultError::Malformed(EXPORT_VERIFICATION_FAILED.to_string()));
        let mut meant = VaultContents::with_entries(Uuid::new_v4(), many_entries(3));
        meant.carried.payload_fields.insert("later_payload_field".to_string(), serde_json::json!("keep"));
        let key = export_key();
        let sealed = seal_file(
            FileParts {
                vault_id: meant.vault_id,
                entries: &meant.entries,
                tombstones: &[],
                payload_fields: &meant.carried.payload_fields,
                slots: vec![key.slot.clone()],
                file_fields: &BTreeMap::new(),
            },
            &key.key,
        )
        .unwrap();
        assert_eq!(verify_export(&sealed, &meant, &key.slot, &key.wrapping_key), Ok(()));

        let differing = |change: &dyn Fn(&mut VaultContents)| {
            let mut other = meant.clone();
            change(&mut other);
            other
        };
        for (what, other) in [
            ("an entry fewer", differing(&|v| { v.entries.pop(); })),
            ("an entry more", differing(&|v| v.entries.push(entry(Uuid::new_v4(), "x", "y", "JBSWY3DPEHPK3PXP", 1)))),
            ("an entry's account", differing(&|v| v.entries[1].account.push('!'))),
            ("an entry's secret", differing(&|v| v.entries[2].secret = "KRSXG5CTMVRXEZLU".into())),
            ("an entry's unknown field", differing(&|v| { v.entries[0].ext.insert("later".to_string(), serde_json::json!(1)); })),
            ("the order", differing(&|v| v.entries.swap(0, 2))),
            ("a payload-level field", differing(&|v| { v.carried.payload_fields.insert("later_payload_field".to_string(), serde_json::json!("lose")); })),
            ("the payload-level fields", differing(&|v| v.carried.payload_fields.clear())),
            ("the vault id", differing(&|v| v.vault_id = Uuid::new_v4())),
        ] {
            assert_eq!(verify_export(&sealed, &other, &key.slot, &key.wrapping_key), failed, "{what}");
        }

        // What an export leaves out is not expected back: the tombstones,
        // the device file's slots and its top-level fields.
        let with_what_is_left_out = differing(&|v| {
            v.tombstones.push(Tombstone { id: Uuid::new_v4(), deleted_at: 1 });
            v.carried.file_fields.insert("device_only".to_string(), serde_json::json!(1));
            v.carried.slots.push(Slot { slot_type: "device".to_string(), fields: BTreeMap::new() });
        });
        assert_eq!(verify_export(&sealed, &with_what_is_left_out, &key.slot, &key.wrapping_key), Ok(()));

        // A file with a tombstone in it is not an export.
        let with_a_tombstone = seal_file(
            FileParts {
                vault_id: meant.vault_id,
                entries: &meant.entries,
                tombstones: &[Tombstone { id: Uuid::new_v4(), deleted_at: 1 }],
                payload_fields: &meant.carried.payload_fields,
                slots: vec![key.slot.clone()],
                file_fields: &BTreeMap::new(),
            },
            &key.key,
        )
        .unwrap();
        assert_eq!(verify_export(&with_a_tombstone, &meant, &key.slot, &key.wrapping_key), failed);
    }

    // ---- Decision B: a payload schema other than 1 is refused -------------

    fn schema_refused(schema: u32) -> Result<VaultContents, VaultError> {
        Err(VaultError::UnsupportedSchema(schema))
    }

    #[test]
    fn a_payload_of_any_schema_but_one_is_refused_on_every_way_in_and_read_as_nothing() {
        let key = crypto::VaultKey::generate();
        let good_entry = live_json(Uuid::new_v4(), "alice", "JBSWY3DPEHPK3PXP");
        let export_slot = || {
            let wrap = crypto::wrap_key_with_passphrase_params(&key, PASSPHRASE, FAST).unwrap();
            vec![Slot::from_passphrase(&wrap)]
        };

        // (what the payload has for `schema`, what the refusal carries)
        let cases: Vec<(&str, u32)> = vec![
            ("2", 2),
            ("0", 0),
            ("7", 7),
            ("99999", 99_999),
            ("100000", 100_000),
            ("4294967296", 100_000),
            ("18446744073709551615", 100_000),
            // Not the whole number 1, written as a JSON integer.
            ("1.0", 0),
            ("1e0", 0),
            ("-1", 0),
            ("\"1\"", 0),
            ("true", 0),
            ("null", 0),
            ("[1]", 0),
            ("{\"schema\":1}", 0),
            ("18446744073709551616", 0),
        ];
        for (schema, carried) in cases {
            // A payload that is otherwise exactly what this version reads…
            let readable = format!(r#"{{"schema":{schema},"entries":[{good_entry}]}}"#);
            // …and one that this version could make nothing of — as a later
            // schema may well be. It is refused for its schema all the
            // same, not as malformed.
            let unreadable = format!(r#"{{"entries":{{"by_id":{{}}}},"schema":{schema},"accounts":"elsewhere"}}"#);

            for payload in [readable, unreadable] {
                let device_file = seal_raw_bytes(payload.as_bytes(), &key, Vec::new(), &[]);
                assert_eq!(open_vault(&device_file, &key), schema_refused(carried), "{payload}");

                let export_file = seal_raw_bytes(payload.as_bytes(), &key, export_slot(), &[]);
                assert_eq!(open_vault_with_passphrase(&export_file, PASSPHRASE), schema_refused(carried), "{payload}");
            }
        }

        // No `schema` at all.
        let none = format!(r#"{{"entries":[{good_entry}]}}"#);
        assert_eq!(open_vault(&seal_raw_bytes(none.as_bytes(), &key, Vec::new(), &[]), &key), schema_refused(0));

        // A payload that says it twice is not chosen between, even if both
        // say 1: it is malformed.
        for twice in [r#"{"schema":1,"schema":1,"entries":[]}"#, r#"{"schema":1,"entries":[],"schema":2}"#] {
            assert_eq!(open_vault(&seal_raw_bytes(twice.as_bytes(), &key, Vec::new(), &[]), &key), malformed_payload());
        }

        // And schema 1 is read, wherever in the payload it is written.
        for one in [
            format!(r#"{{"schema":1,"entries":[{good_entry}]}}"#),
            format!(r#"{{"entries":[{good_entry}],"later":{{"schema":7}},"schema":1}}"#),
            format!(r#"{{ "entries" : [{good_entry}] , "schema" : 1 }}"#),
        ] {
            let opened = open_vault(&seal_raw_bytes(one.as_bytes(), &key, Vec::new(), &[]), &key).unwrap();
            assert_eq!(opened.entries.len(), 1, "{one}");
        }

        // What the refusal says, and that it is not the one for the file's
        // `version`.
        assert_eq!(
            VaultError::UnsupportedSchema(7).to_string(),
            "unsupported payload schema 7 (this build only reads schema 1)"
        );
        assert_eq!(
            VaultError::UnsupportedSchema(100_000).to_string(),
            "unsupported payload schema 100000 or more (this build only reads schema 1)"
        );
        assert_ne!(VaultError::UnsupportedSchema(2), VaultError::UnsupportedVersion(2));
    }

    #[test]
    fn every_file_this_code_base_has_written_says_schema_one() {
        // The writer has written the constant, and the constant has been 1,
        // in every revision since the crate was created (`git log -S
        // PAYLOAD_SCHEMA`). These are the three files that exist from
        // before today; each is decrypted here and its payload looked at.
        assert_eq!(PAYLOAD_SCHEMA, 1);

        let schema_of = |bytes: &[u8], key: &crypto::VaultKey| payload_json(bytes, key)["schema"].clone();
        let key_from_the_slot = |bytes: &[u8], passphrase: &str| {
            let file: VaultFile = serde_json::from_slice(bytes).unwrap();
            crypto::unwrap_key_from_passphrase(&file.slots.iter().find_map(Slot::as_passphrase).unwrap(), passphrase).unwrap()
        };

        let golden = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/s5_export_sample.ferrumvault")).unwrap();
        assert_eq!(schema_of(&golden, &key_from_the_slot(&golden, "s5-fixture-passphrase-do-not-reuse")), serde_json::json!(1));

        let export = fixture("prerelease_export_with_full_entry_tombstone.ferrumvault");
        assert_eq!(schema_of(&export, &key_from_the_slot(&export, PRERELEASE_PASSPHRASE)), serde_json::json!(1));

        let device = fixture("prerelease_device_vault_with_full_entry_tombstone.ferrumvault");
        assert_eq!(schema_of(&device, &crypto::VaultKey::from_bytes([0x42; crypto::KEY_LEN])), serde_json::json!(1));

        // And everything written today.
        let key = crypto::VaultKey::generate();
        let contents = VaultContents::with_entries(Uuid::new_v4(), many_entries(1));
        assert_eq!(schema_of(&seal_vault(&contents, &key).unwrap(), &key), serde_json::json!(1));
        let export = seal_export(&contents, PASSPHRASE, FAST).unwrap();
        assert_eq!(schema_of(&export, &key_from_the_slot(&export, PASSPHRASE)), serde_json::json!(1));
    }

    // ---- Decision A: the size of an entry's unknown fields ----------------

    /// `value` with every number replaced by one that is written in exactly
    /// twenty-four characters.
    fn with_numbers_at_their_longest(value: &JsonValue) -> JsonValue {
        match value {
            JsonValue::Number(_) => serde_json::json!(-2.225_073_858_507_201_4e-308),
            JsonValue::Array(items) => JsonValue::Array(items.iter().map(with_numbers_at_their_longest).collect()),
            JsonValue::Object(members) => {
                JsonValue::Object(members.iter().map(|(name, member)| (name.clone(), with_numbers_at_their_longest(member))).collect())
            }
            other => other.clone(),
        }
    }

    #[test]
    fn the_size_of_unknown_fields_is_their_compact_json_with_every_number_counted_as_twenty_four_bytes() {
        let fields = |value: JsonValue| -> BTreeMap<String, JsonValue> { value.as_object().unwrap().clone().into_iter().collect() };
        let written = |fields: &BTreeMap<String, JsonValue>| serde_json::to_vec(fields).unwrap().len();

        // The rule, case by case, as `FORMAT.md` gives it.
        assert_eq!(unknown_fields_size(&BTreeMap::new()), 2, "{{}}");
        assert_eq!(unknown_fields_size(&fields(serde_json::json!({ "a": null }))), "{\"a\":null}".len());
        assert_eq!(unknown_fields_size(&fields(serde_json::json!({ "a": true, "b": false }))), "{\"a\":true,\"b\":false}".len());
        assert_eq!(unknown_fields_size(&fields(serde_json::json!({ "a": "text" }))), "{\"a\":\"text\"}".len());
        assert_eq!(unknown_fields_size(&fields(serde_json::json!({ "a": [] }))), "{\"a\":[]}".len());
        assert_eq!(unknown_fields_size(&fields(serde_json::json!({ "a": {} }))), "{\"a\":{}}".len());
        assert_eq!(unknown_fields_size(&fields(serde_json::json!({ "a": ["x", ["y"], { "k": "z" }] }))), r#"{"a":["x",["y"],{"k":"z"}]}"#.len());
        // A number is 24, whatever it is and however a writer would put it.
        for number in [serde_json::json!(0), serde_json::json!(-1), serde_json::json!(1e2), serde_json::json!(u64::MAX), serde_json::json!(0.1)] {
            assert_eq!(unknown_fields_size(&fields(serde_json::json!({ "n": number }))), "{\"n\":}".len() + 24, "{number}");
        }
        assert_eq!(UNKNOWN_FIELD_NUMBER_SIZE, 24);
        assert_eq!(serde_json::to_string(&serde_json::json!(-2.225_073_858_507_201_4e-308)).unwrap().len(), 24);
        assert_eq!(serde_json::to_string(&serde_json::json!(u64::MAX)).unwrap().len(), 20);
        assert_eq!(serde_json::to_string(&serde_json::json!(i64::MIN)).unwrap().len(), 20);

        // The characters of a string and of a member's name: two for a
        // quotation mark or a backslash and for the five short escapes, six
        // for any other control character, and its UTF-8 bytes for
        // everything else — including the solidus, DEL and U+2028, which
        // some writers escape and this measure does not.
        let awkward = "plain \" \\ \u{8} \t \n \u{c} \r \0 \u{1f} / \u{7f} é 東 👍 \u{2028}";
        assert_eq!(unknown_fields_size(&fields(serde_json::json!({ awkward: awkward }))), written(&fields(serde_json::json!({ awkward: awkward }))));
        for c in (0u32..0x300).filter_map(char::from_u32) {
            let one = fields(serde_json::json!({ "k": c.to_string() }));
            assert_eq!(unknown_fields_size(&one), written(&one), "U+{:04X}", u32::from(c));
        }

        // And for anything: what this implementation would write, were
        // every number at its longest.
        let tree = serde_json::json!({
            "later_field": { "list": [1, 2.5, "three", null, true, [], {}], "name": "a\nb", "deep": { "deeper": [{ "x": -7 }] } },
            "another": "é",
            "": 0
        });
        assert_eq!(unknown_fields_size(&fields(tree.clone())), written(&fields(with_numbers_at_their_longest(&tree))));
        // The order of members does not change it (a map has none; the same
        // members counted from a differently-ordered text are the same).
        let reordered: JsonValue = serde_json::from_str(r#"{"b":[1,"x"],"a":{"z":null,"y":"q"}}"#).unwrap();
        let ordered: JsonValue = serde_json::from_str(r#"{"a":{"y":"q","z":null},"b":[1,"x"]}"#).unwrap();
        assert_eq!(unknown_fields_size(&fields(reordered)), unknown_fields_size(&fields(ordered)));
    }

    /// An entry whose unknown fields measure exactly `size` bytes.
    fn entry_with_unknown_fields_of(size: usize) -> Entry {
        let mut e = entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100);
        // `{"pad":"…"}` is 10 bytes around the padding.
        e.ext.insert("pad".to_string(), JsonValue::String("x".repeat(size - 10)));
        assert_eq!(unknown_fields_size(&e.ext), size);
        e
    }

    #[test]
    fn a_vault_with_an_account_over_the_unknown_data_cap_is_not_exported_and_one_at_the_cap_is() {
        assert_eq!(MAX_IMPORT_ENTRY_UNKNOWN_BYTES, 65_536);
        let refused = Err(VaultError::Malformed(EXPORT_ENTRY_UNKNOWN_FIELDS_TOO_LARGE.to_string()));

        // At the cap: exported, and the unknown data is in the export.
        let at_the_cap = VaultContents::with_entries(Uuid::new_v4(), vec![entry_with_unknown_fields_of(65_536)]);
        assert_eq!(at_the_cap.check_exportable(), Ok(()));
        let export = seal_export(&at_the_cap, PASSPHRASE, FAST).unwrap();
        assert_eq!(import_entries(&export, PASSPHRASE).unwrap(), at_the_cap.entries);

        // One byte over, on one account among others: no export — refused
        // before any key is derived, in both steps of an export.
        let mut entries = many_entries(3);
        entries.insert(1, entry_with_unknown_fields_of(65_537));
        let over = VaultContents::with_entries(Uuid::new_v4(), entries);
        assert_eq!(over.check_exportable().map_err(Err::<VaultContents, _>), Err(refused.clone()));
        assert_eq!(seal_export(&over, PASSPHRASE, FAST).map(|_| ()), refused.clone().map(|_: VaultContents| ()));
        assert_eq!(export_key().seal(&over).map(|_| ()), refused.clone().map(|_: VaultContents| ()));
        let started = std::time::Instant::now();
        assert!(seal_vault_for_export(&over, PASSPHRASE).is_err());
        assert!(started.elapsed() < std::time::Duration::from_millis(500), "no key was derived for it");

        // The on-device file is not second-guessed: it is saved and opened
        // whatever its entries carry.
        let key = crypto::VaultKey::generate();
        assert_eq!(open_vault(&seal_vault(&over, &key).unwrap(), &key).unwrap(), over);
    }

    // ---- Ids that appear more than once in a device file -------------------

    #[test]
    fn a_device_file_that_uses_an_id_more_than_once_opens_into_a_vault_in_which_every_id_means_one_thing() {
        let key = crypto::VaultKey::generate();
        let id = |n: u128| Uuid::from_u128(0x1000_0000_0000_4000_8000_0000_0000_0000 | n);
        let live = |id: Uuid, account: &str, secret: &str, updated_at: i64| {
            let mut element = live_json(id, account, secret);
            element["updated_at"] = serde_json::json!(updated_at);
            element
        };
        let deleted = |id: Uuid, deleted_at: i64| serde_json::json!({ "id": id, "deleted_at": deleted_at });

        let file = seal_raw(
            &payload_of(vec![
                // The same id live twice with the same secret: one account,
                // saved twice. The later copy is kept, where the first was.
                live(id(1), "saved-twice (older)", "JBSWY3DPEHPK3PXP", 10),
                live(id(2), "between", "KRSXG5CTMVRXEZLU", 10),
                live(id(1), "saved-twice (newer)", "JBSWY3DPEHPK3PXP", 20),
                // The same id live twice with different secrets: two
                // accounts. Both stay; the later gets another id.
                live(id(3), "first of two", "JBSWY3DPEHPK3PXP", 10),
                live(id(3), "second of two", "KRSXG5CTMVRXEZLU", 10),
                live(id(3), "third of two", "MZXW6YTBOI", 10),
                // An id that is live and deleted: it is live.
                deleted(id(2), 500),
                // An id deleted twice: one tombstone, the later time.
                deleted(id(4), 100),
                deleted(id(5), 300),
                deleted(id(4), 200),
            ]),
            &key,
        );

        let opened = open_vault(&file, &key).unwrap();
        let shown: Vec<(Uuid, &str)> = opened.entries.iter().map(|e| (e.id, e.account.as_str())).collect();
        assert_eq!(
            shown,
            vec![
                (id(1), "saved-twice (newer)"),
                (id(2), "between"),
                (id(3), "first of two"),
                // id(3) with the lowest number XORed in that gives an id
                // nothing here has: not 1 or 2 (those give ids 2 and 1,
                // which are taken) but 3; and then, for the third, 4.
                (id(3 ^ 3), "second of two"),
                (id(3 ^ 4), "third of two"),
            ]
        );
        assert_eq!(opened.tombstones, vec![Tombstone { id: id(4), deleted_at: 200 }, Tombstone { id: id(5), deleted_at: 300 }]);

        // Nothing about it is random: the same file is the same vault every
        // time, and what it is saved as opens as itself.
        assert_eq!(open_vault(&file, &key).unwrap(), opened);
        let saved = seal_vault(&opened, &key).unwrap();
        assert_eq!(open_vault(&saved, &key).unwrap(), opened);

        // A new id never lands on one that is taken: here the first
        // candidate is, so the next is used.
        let file = seal_raw(
            &payload_of(vec![
                live(id(8), "a", "JBSWY3DPEHPK3PXP", 1),
                live(id(8 ^ 1), "the first candidate is taken", "JBSWY3DPEHPK3PXP", 1),
                live(id(8), "b", "KRSXG5CTMVRXEZLU", 1),
            ]),
            &key,
        );
        let opened = open_vault(&file, &key).unwrap();
        assert_eq!(opened.entries.iter().map(|e| e.id).collect::<Vec<_>>(), vec![id(8), id(8 ^ 1), id(8 ^ 2)]);

        // A file whose ids are already one each is left exactly as it is
        // (which is every file this version writes).
        let ordinary = VaultContents {
            tombstones: vec![Tombstone { id: Uuid::new_v4(), deleted_at: 3 }],
            ..VaultContents::with_entries(Uuid::new_v4(), many_entries(4))
        };
        assert_eq!(open_vault(&seal_vault(&ordinary, &key).unwrap(), &key).unwrap(), ordinary);

        // An import is not settled this way: what a merge does with the
        // entries of an imported file is the merge rules' to say.
        let slot = Slot::from_passphrase(&crypto::wrap_key_with_passphrase_params(&key, PASSPHRASE, FAST).unwrap());
        let export = seal_raw_bytes(
            payload_of(vec![live(id(1), "a", "JBSWY3DPEHPK3PXP", 1), live(id(1), "b", "KRSXG5CTMVRXEZLU", 1), deleted(id(1), 5)])
                .to_string()
                .as_bytes(),
            &key,
            vec![slot],
            &[],
        );
        let imported = open_vault_with_passphrase(&export, PASSPHRASE).unwrap();
        assert_eq!(imported.entries.iter().map(|e| e.id).collect::<Vec<_>>(), vec![id(1), id(1)]);
        assert_eq!(imported.tombstones.len(), 1);
    }

    // ---- 1. A lock overwrites the secrets where they are --------------------

    #[test]
    fn wiping_a_vaults_secrets_overwrites_each_one_where_it_is_and_leaves_the_rest() {
        let mut contents = VaultContents::with_entries(Uuid::new_v4(), many_entries(3));
        contents.entries[1].secret = "KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU".into();
        let before: Vec<(*const u8, usize)> =
            contents.entries.iter().map(|e| (e.secret.expose().as_ptr(), e.secret.expose().capacity())).collect();
        let accounts: Vec<String> = contents.entries.iter().map(|e| e.account.clone()).collect();

        contents.wipe_secrets();

        for (entry, (address, capacity)) in contents.entries.iter().zip(before) {
            // Still there to be looked at — this is live memory — and
            // empty, in the buffer it has always had, every byte of which
            // is zero.
            assert!(entry.secret.expose().is_empty());
            assert_eq!(entry.secret.expose().as_ptr(), address);
            assert_eq!(entry.secret.expose().capacity(), capacity);
            // SAFETY: `address` and `capacity` are those of the `String`
            // the entry still owns and has not reallocated (checked just
            // above); `zeroize` wrote a zero to every one of its `capacity`
            // bytes, so all of them are initialized.
            let bytes = unsafe { std::slice::from_raw_parts(address, capacity) };
            assert!(bytes.iter().all(|byte| *byte == 0), "{bytes:?}");
        }
        // Names are not secrets, and are not touched.
        assert_eq!(contents.entries.iter().map(|e| e.account.clone()).collect::<Vec<_>>(), accounts);
        // Doing it again changes nothing.
        contents.wipe_secrets();
        assert!(contents.entries.iter().all(|e| e.secret.expose().is_empty()));
    }

    // ======================================================================
    // After the second pass of the third review (2026-12-11): text limits;
    // repeated ids, again
    // ======================================================================

    #[test]
    fn a_text_field_is_measured_in_unicode_scalar_values_and_each_field_has_its_limit() {
        assert_eq!((MAX_ISSUER_CHARS, MAX_ACCOUNT_CHARS, MAX_NOTE_CHARS), (255, 255, 4_096));
        for (field, limit) in [(TextField::Issuer, 255), (TextField::Account, 255), (TextField::Note, 4_096)] {
            assert_eq!(field.limit(), limit);
            assert!(!field.is_too_long(""));
            // A character is a scalar value, whether it is one byte of
            // UTF-8, two, three or four: exactly the limit of each is in,
            // one more is out.
            for character in ["a", "é", "東", "👍", "\u{0}", "\n"] {
                assert!(!field.is_too_long(&character.repeat(limit)), "{limit} of {character:?}");
                assert!(field.is_too_long(&character.repeat(limit + 1)), "{} of {character:?}", limit + 1);
            }
            // Not what a person calls a letter: `e` with a combining accent
            // is two, and nothing is normalised first.
            let decomposed = "e\u{301}";
            assert!(!field.is_too_long(&decomposed.repeat(limit / 2)));
            assert!(field.is_too_long(&decomposed.repeat(limit / 2 + 1)));
            // Not trimmed either: spaces count.
            assert!(field.is_too_long(&" ".repeat(limit + 1)));
        }
        assert_eq!(TextField::Issuer.too_long(), "the issuer is longer than 255 characters");
        assert_eq!(TextField::Account.too_long(), "the account name is longer than 255 characters");
        assert_eq!(TextField::Note.too_long(), "the note is longer than 4,096 characters");

        // The first field over its limit is the one named; a note may be
        // longer than a name may.
        let long = "x".repeat(5_000);
        assert_eq!(text_field_over_limit(Some(&long), &long, Some(&long)), Some(TextField::Issuer));
        assert_eq!(text_field_over_limit(None, &long, Some(&long)), Some(TextField::Account));
        assert_eq!(text_field_over_limit(Some("i"), "a", Some(&long)), Some(TextField::Note));
        assert_eq!(text_field_over_limit(Some("i"), "a", Some(&long[..4_096])), None);
        assert_eq!(text_field_over_limit(None, &long[..256], None), Some(TextField::Account));
        assert_eq!(text_field_over_limit(None, "", None), None);

        let mut entry = fully_populated_entry();
        assert_eq!(entry.text_field_over_limit(), None);
        entry.note = Some(long);
        assert_eq!(entry.text_field_over_limit(), Some(TextField::Note));
    }

    #[test]
    fn a_vault_with_a_text_field_over_its_limit_opens_and_saves_as_it_is_and_is_not_exported() {
        type Change = (&'static str, Box<dyn Fn(&mut Entry, usize)>);
        let fields: Vec<Change> = vec![
            ("issuer", Box::new(|e, over| e.issuer = Some("i".repeat(255 + over)))),
            ("account", Box::new(|e, over| e.account = "a".repeat(255 + over))),
            ("note", Box::new(|e, over| e.note = Some("n".repeat(4_096 + over)))),
            ("secret", Box::new(|e, over| e.secret = "A".repeat(1_024 + over).into())),
        ];
        let refused: Result<(), VaultError> = Err(VaultError::Malformed(EXPORT_ENTRY_TEXT_TOO_LONG.to_string()));
        for (field, set) in fields {
            let vault_with = |over: usize| {
                let mut contents = VaultContents::with_entries(Uuid::new_v4(), many_entries(3));
                set(&mut contents.entries[1], over);
                contents
            };
            // One character over. The on-device vault is not second-guessed:
            // it seals and opens exactly as it is…
            let over = vault_with(1);
            let key = crypto::VaultKey::generate();
            assert_eq!(open_vault(&seal_vault(&over, &key).unwrap(), &key).unwrap(), over, "{field}");
            // …and is not exported: this version's own import would bring
            // the backup back without that account.
            assert_eq!(over.check_exportable(), refused, "{field}");
            assert_eq!(
                ExportKey::derive_with(PASSPHRASE, FAST).unwrap().seal(&over),
                Err(VaultError::Malformed(EXPORT_ENTRY_TEXT_TOO_LONG.to_string())),
                "{field}"
            );

            // At the limit it is exported, and comes back whole.
            let at = vault_with(0);
            assert_eq!(at.check_exportable(), Ok(()), "{field}");
            let export = seal_export(&at, PASSPHRASE, FAST).unwrap();
            assert_eq!(open_vault_with_passphrase(&export, PASSPHRASE).unwrap().entries, at.entries, "{field}");
        }
    }

    #[test]
    fn the_entries_that_keep_a_vault_from_being_exported_are_named_each_with_every_reason() {
        use ExportBlock::{TextTooLong, UnknownFieldsTooLarge};
        // Each thing that can be wrong with an entry, one character or one
        // byte over, and the same at its limit.
        type Change = Box<dyn Fn(&mut Entry, usize)>;
        let unknown = |e: &mut Entry, over: usize| {
            // `{"pad":"…"}` is 10 bytes around the padding.
            e.ext.insert("pad".to_string(), JsonValue::String("x".repeat(MAX_IMPORT_ENTRY_UNKNOWN_BYTES - 10 + over)));
        };
        let faults: Vec<(ExportBlock, Change)> = vec![
            (TextTooLong(TextField::Issuer), Box::new(|e, over| e.issuer = Some("i".repeat(255 + over)))),
            (TextTooLong(TextField::Account), Box::new(|e, over| e.account = "a".repeat(255 + over))),
            (TextTooLong(TextField::Note), Box::new(|e, over| e.note = Some("👍".repeat(4_096 + over)))),
            (TextTooLong(TextField::Secret), Box::new(|e, over| e.secret = "A".repeat(1_024 + over).into())),
            (UnknownFieldsTooLarge, Box::new(unknown)),
        ];

        // A vault no entry of which is in the way: nothing is named, and it
        // is exportable — with every field of one entry exactly at its
        // limit, too.
        let mut fine = VaultContents::with_entries(Uuid::new_v4(), many_entries(4));
        for (_, set) in &faults {
            set(&mut fine.entries[2], 0);
        }
        assert_eq!(fine.entries[2].export_blocks().collect::<Vec<_>>(), []);
        assert_eq!(fine.entries_blocking_export(), []);
        assert_eq!(fine.check_exportable(), Ok(()));

        // Each fault on its own: that entry is named, with that reason and
        // no other, and the vault is refused.
        for (block, set) in &faults {
            let mut vault = fine.clone();
            set(&mut vault.entries[1], 1);
            assert_eq!(vault.entries_blocking_export(), [(vault.entries[1].id, vec![*block])], "{block:?}");
            assert!(vault.check_exportable().is_err(), "{block:?}");
        }

        // Every fault at once on one entry, and two of them on another:
        // every reason is given, in the order issuer, account, note,
        // secret, unknown fields, and the entries in the vault's order.
        let mut vault = fine.clone();
        for (_, set) in &faults {
            set(&mut vault.entries[3], 1);
        }
        (faults[2].1)(&mut vault.entries[0], 1);
        (faults[4].1)(&mut vault.entries[0], 1);
        assert_eq!(
            vault.entries_blocking_export(),
            [
                (vault.entries[0].id, vec![TextTooLong(TextField::Note), UnknownFieldsTooLarge]),
                (vault.entries[3].id, faults.iter().map(|(block, _)| *block).collect::<Vec<_>>()),
            ]
        );
        // The refusal itself is the one it always was: the unknown data is
        // said first, since no edit can put that right.
        assert_eq!(vault.check_exportable(), Err(VaultError::Malformed(EXPORT_ENTRY_UNKNOWN_FIELDS_TOO_LARGE.to_string())));

        // The two never disagree: over every combination of faults on a
        // vault's entries, an entry is named exactly when the vault is
        // refused on some entry's account.
        for combination in 0u32..(1 << faults.len()) {
            let mut vault = fine.clone();
            for (bit, (_, set)) in faults.iter().enumerate() {
                if combination & (1 << bit) != 0 {
                    set(&mut vault.entries[bit % 4], 1);
                }
            }
            let named = vault.entries_blocking_export();
            assert_eq!(named.is_empty(), vault.check_exportable().is_ok(), "combination {combination:05b}");
            assert_eq!(named.iter().map(|(_, blocks)| blocks.len()).sum::<usize>(), combination.count_ones() as usize);
        }

        // What cannot be laid at one entry's door is not: a vault with more
        // accounts than a backup may hold is refused, and names none.
        let too_many = VaultContents::with_entries(Uuid::new_v4(), many_entries(MAX_IMPORT_ENTRIES + 1));
        assert!(too_many.check_exportable().is_err());
        assert_eq!(too_many.entries_blocking_export(), []);
    }

    #[test]
    fn two_entries_show_the_same_codes_only_if_nothing_a_code_depends_on_differs() {
        let base = fully_populated_entry();
        assert!(base.shows_the_same_codes_as(&base.clone()));

        // What a code does not depend on.
        let mut renamed = base.clone();
        renamed.id = Uuid::new_v4();
        renamed.issuer = None;
        renamed.account = "another name".to_string();
        renamed.note = None;
        renamed.favorite = !renamed.favorite;
        renamed.sort += 1;
        renamed.created_at += 1;
        renamed.updated_at += 1;
        renamed.ext.insert("later".to_string(), serde_json::json!(1));
        assert!(base.shows_the_same_codes_as(&renamed));

        // What it does: each of these is another generator.
        type Change = (&'static str, Box<dyn Fn(&mut Entry)>);
        let changes: Vec<Change> = vec![
            ("secret", Box::new(|e| e.secret = "KRSXG5CTMVRXEZLU".into())),
            ("algorithm", Box::new(|e| e.algorithm = if e.algorithm == Algorithm::Sha1 { Algorithm::Sha256 } else { Algorithm::Sha1 })),
            ("digits", Box::new(|e| e.digits = if e.digits == 6 { 8 } else { 6 })),
            ("period", Box::new(|e| e.period = Some(e.period.unwrap_or(30) + 30))),
            ("counter", Box::new(|e| e.counter = Some(e.counter.unwrap_or(0) + 1))),
            ("type", Box::new(|e| e.entry_type = if e.entry_type == EntryType::Totp { EntryType::Hotp } else { EntryType::Totp })),
        ];
        for (what, change) in changes {
            let mut other = base.clone();
            change(&mut other);
            assert!(!base.shows_the_same_codes_as(&other), "{what}");
            assert!(!other.shows_the_same_codes_as(&base), "{what}");
        }
    }

    #[test]
    fn settling_repeated_ids_loses_nothing_that_shows_a_code_and_forgets_no_other_entrys_deletion() {
        let key = crypto::VaultKey::generate();
        let x = Uuid::parse_str("aaaaaaaa-0000-4000-8000-0000000000f0").unwrap();
        let near = |k: u128| Uuid::from_u128(x.as_u128() ^ k);
        let live = |id: Uuid, account: &str, secret: &str, updated_at: i64| {
            let mut element = live_json(id, account, secret);
            element["updated_at"] = serde_json::json!(updated_at);
            element
        };
        let deleted = |id: Uuid, deleted_at: i64| serde_json::json!({ "id": id, "deleted_at": deleted_at });
        let open = |elements: Vec<serde_json::Value>| {
            let opened = open_vault(&seal_raw(&payload_of(elements), &key), &key).unwrap();
            // Settled: every id is on one live entry or one tombstone.
            let mut ids: Vec<Uuid> = opened.entries.iter().map(|e| e.id).chain(opened.tombstones.iter().map(|t| t.id)).collect();
            let all = ids.len();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), all, "an id still means two things");
            // And it stays as it is: saved and opened again, the same vault.
            assert_eq!(open_vault(&seal_vault(&opened, &key).unwrap(), &key).unwrap(), opened);
            opened
        };
        let shown = |opened: &VaultContents| -> Vec<(Uuid, String)> {
            opened.entries.iter().map(|e| (e.id, e.account.clone())).collect()
        };
        const S1: &str = "JBSWY3DPEHPK3PXP";
        const S2: &str = "KRSXG5CTMVRXEZLU";

        // One id three times, with secrets s1, s2, s2. The two with s2 are
        // one account saved twice — each is compared with every entry that
        // came under the id before it, not only the first — and the later
        // copy is kept, under the id the earlier one was given.
        let opened = open(vec![live(x, "A", S1, 1), live(x, "B", S2, 1), live(x, "C", S2, 2)]);
        assert_eq!(shown(&opened), vec![(x, "A".to_string()), (near(1), "C".to_string())]);
        // …and the earlier copy, when it is the later-changed one.
        let opened = open(vec![live(x, "A", S1, 1), live(x, "B", S2, 5), live(x, "C", S2, 2)]);
        assert_eq!(shown(&opened), vec![(x, "A".to_string()), (near(1), "B".to_string())]);

        // The same id and the same secret, but another digit count (and,
        // each in turn, another algorithm, period, type): two generators of
        // different codes. Neither is dropped.
        for (what, change) in [
            ("digits", serde_json::json!({ "digits": 8 })),
            ("algorithm", serde_json::json!({ "algorithm": "SHA256" })),
            ("period", serde_json::json!({ "period": 60 })),
            ("type", serde_json::json!({ "type": "hotp", "counter": 0 })),
        ] {
            let mut other = live(x, "other", S1, 5);
            for (name, value) in change.as_object().unwrap() {
                other[name] = value.clone();
            }
            let opened = open(vec![live(x, "six", S1, 1), other]);
            assert_eq!(shown(&opened), vec![(x, "six".to_string()), (near(1), "other".to_string())], "{what}");
        }
        // Differing only in what they are called, they are one account: the
        // later-changed copy.
        let opened = open(vec![live(x, "old name", S1, 1), live(x, "new name", S1, 5)]);
        assert_eq!(shown(&opened), vec![(x, "new name".to_string())]);

        // An entry that has to be given another id is given one that
        // nothing in the file has — including an entry that comes *after*
        // it. `x ⊕ 1` really is another entry's id here: the two are not
        // merged (they even have the same secret), and each keeps what is
        // its own.
        let opened = open(vec![live(x, "A", S1, 1), live(x, "B", S2, 1), live(near(1), "N", S2, 9)]);
        assert_eq!(shown(&opened), vec![(x, "A".to_string()), (near(2), "B".to_string()), (near(1), "N".to_string())]);

        // …and including a *deleted* entry. `x ⊕ 1` was deleted: its marker
        // stays, and the entry that needed a new id did not take that one —
        // which would have made a deleted entry live, and lost the record
        // of its deletion.
        let opened = open(vec![live(x, "A", S1, 1), live(x, "B", S2, 1), deleted(near(1), 1_800_000_000)]);
        assert_eq!(shown(&opened), vec![(x, "A".to_string()), (near(2), "B".to_string())]);
        assert_eq!(opened.tombstones, vec![Tombstone { id: near(1), deleted_at: 1_800_000_000 }]);

        // Two entries re-identified from one id get different ids, and
        // neither takes one given to the other.
        let opened = open(vec![live(x, "A", S1, 1), live(x, "B", S2, 1), live(x, "C", "MZXW6YTBOI", 1)]);
        assert_eq!(shown(&opened), vec![(x, "A".to_string()), (near(1), "B".to_string()), (near(2), "C".to_string())]);

        // An id both live and deleted is live; one deleted twice is one
        // marker with the later time.
        let opened = open(vec![live(x, "a", S1, 1), deleted(x, 1_800_000_000)]);
        assert_eq!((shown(&opened), opened.tombstones.len()), (vec![(x, "a".to_string())], 0));
        let opened = open(vec![live(near(1), "other", S1, 1), deleted(x, 1_800_000_000), deleted(x, 1_800_000_500)]);
        assert_eq!(opened.tombstones, vec![Tombstone { id: x, deleted_at: 1_800_000_500 }]);
    }

    #[test]
    fn the_size_of_unknown_fields_is_of_the_entry_as_read_and_a_number_costs_twenty_four_bytes_of_it() {
        // The two statements `FORMAT.md` §6 rule 7 makes about the size.
        //
        // A number is 24 bytes however it is written — 25 with its comma:
        // 2,621 of them under a one-letter name are within the cap, and
        // 2,622 zeros, five kilobytes as written, are over it.
        let numbers = |count: usize| -> BTreeMap<String, JsonValue> {
            [("n".to_string(), JsonValue::Array(vec![serde_json::json!(0); count]))].into()
        };
        assert_eq!(unknown_fields_size(&numbers(2_621)), 65_532);
        assert_eq!(unknown_fields_size(&numbers(2_622)), 65_557);
        assert_eq!(serde_json::to_string(&numbers(2_622)).unwrap().len(), 5_251);
        assert!(unknown_fields_size(&numbers(2_622)) > MAX_IMPORT_ENTRY_UNKNOWN_BYTES);

        // A name given more than once counts once, with the last value —
        // which is all that is kept. And `deleted_at: null` on a live entry
        // is not an unknown field.
        let key = crypto::VaultKey::generate();
        let entry = format!(
            r#"{{"id":"3c0f0f6e-2f0b-4a4e-9a55-0d6f3c1f8a10","type":"totp","account":"a","secret":"JBSWY3DPEHPK3PXP","created_at":1,"updated_at":1,"deleted_at":null,"pad":"{first}","pad":"{second}","pad":"{last}"}}"#,
            first = "x".repeat(60_000),
            second = "y".repeat(60_000),
            last = "z".repeat(1_000),
        );
        let payload = format!(r#"{{"schema":1,"entries":[{entry}]}}"#);
        let opened = open_vault(&seal_raw_bytes(payload.as_bytes(), &key, Vec::new(), &[]), &key).unwrap();
        let unknown = &opened.entries[0].ext;
        assert_eq!(unknown.keys().collect::<Vec<_>>(), vec!["pad"]);
        assert_eq!(unknown["pad"], JsonValue::String("z".repeat(1_000)));
        assert_eq!(unknown_fields_size(unknown), 1_010);
    }

    #[test]
    fn a_secret_is_at_most_1024_characters_as_it_is_stored_which_is_640_bytes() {
        assert_eq!((MAX_SECRET_CHARS, MAX_SECRET_BYTES), (1_024, 640));
        // Five bits a character: the two numbers are one limit.
        assert_eq!(MAX_SECRET_CHARS * 5, MAX_SECRET_BYTES * 8);
        assert_eq!(TextField::Secret.limit(), 1_024);
        assert_eq!(TextField::Secret.too_long(), "the secret is longer than 1,024 Base32 characters (640 bytes)");

        let mut entry = fully_populated_entry();
        let mut with_secret = |secret: String| {
            entry.secret = secret.into();
            entry.text_field_over_limit()
        };
        assert_eq!(with_secret("A".repeat(1_024)), None);
        assert_eq!(with_secret("A".repeat(1_025)), Some(TextField::Secret));
        assert_eq!(with_secret("A".repeat(6_000_000)), Some(TextField::Secret));
        // As it is stored: what is counted is the text, whatever is in it —
        // a space, lower case and padding are characters like any other.
        assert_eq!(with_secret(format!("{} {}", "a".repeat(512), "a".repeat(511))), None);
        assert_eq!(with_secret(format!("{} ", "A".repeat(1_024))), Some(TextField::Secret));
        assert_eq!(with_secret(format!("{}======", "A".repeat(1_019))), Some(TextField::Secret));
        // The secret is looked at after the three texts.
        entry.note = Some("n".repeat(5_000));
        assert_eq!(entry.text_field_over_limit(), Some(TextField::Note));

        // For an entry not built yet, whose secret is in hand as bytes and
        // will be stored in its canonical spelling: 640 bytes are 1,024
        // characters, and 641 are 1,026.
        assert_eq!(draft_over_limit(None, "a", &[0u8; 640]), None);
        assert_eq!(draft_over_limit(None, "a", &[0u8; 641]), Some(TextField::Secret));
        assert_eq!(draft_over_limit(None, "a", &[]), None);
        assert_eq!(draft_over_limit(Some(&"i".repeat(256)), "a", &[0u8; 641]), Some(TextField::Issuer));
        assert_eq!(draft_over_limit(None, &"a".repeat(256), &[0u8; 641]), Some(TextField::Account));
    }

    #[test]
    fn the_largest_entry_an_import_takes_is_under_a_hundred_thousand_bytes() {
        // Every bounded thing at its bound, each character one that costs
        // the most bytes in a file: a control character is written
        // `\u000b`, six bytes. (For the secret that is a whitespace
        // character, which Base32 text may have between its letters.)
        let costly = "\u{b}";
        let mut entry = fully_populated_entry();
        entry.entry_type = EntryType::Hotp;
        entry.algorithm = Algorithm::Sha512;
        entry.issuer = Some(costly.repeat(MAX_ISSUER_CHARS));
        entry.account = costly.repeat(MAX_ACCOUNT_CHARS);
        entry.note = Some(costly.repeat(MAX_NOTE_CHARS));
        entry.secret = format!("{}MY", costly.repeat(MAX_SECRET_CHARS - 2)).into();
        entry.digits = 8;
        entry.period = Some(u64::MAX);
        entry.counter = Some(u64::MAX);
        entry.favorite = false;
        entry.sort = i64::MIN;
        entry.created_at = i64::MAX;
        entry.updated_at = i64::MAX;
        entry.ext = [("pad".to_string(), JsonValue::String("x".repeat(MAX_IMPORT_ENTRY_UNKNOWN_BYTES - 10)))].into();
        assert_eq!(entry.text_field_over_limit(), None);
        assert_eq!(unknown_fields_size(&entry.ext), MAX_IMPORT_ENTRY_UNKNOWN_BYTES);

        // The four texts: 5,628 six-byte characters and the two letters a
        // secret cannot do without, 33,770 bytes. The unknown fields:
        // 65,536 less the two braces they are not written with. The rest —
        // the names of the members, the id, every number at its longest —
        // is 311 bytes.
        let written = serde_json::to_string(&entry).unwrap().len();
        assert_eq!(written, 99_615);
        assert_eq!(written, ((255 + 255 + 4_096 + 1_022) * 6 + 2) + (65_536 - 2) + 311);
        assert!(written < 100_000);
    }

    #[test]
    fn the_secrets_in_every_vault_fixture_are_far_inside_the_limit() {
        // `FORMAT.md` §10 says how long the secrets in this repository's
        // files are; this is where that is counted for the three vault
        // files (every element that has a secret, an old-shape deleted
        // entry included).
        let longest_in = |bytes: &[u8], key: &crypto::VaultKey| {
            payload_json(bytes, key)["entries"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|element| element.get("secret").and_then(JsonValue::as_str))
                .map(|secret| secret.chars().count())
                .max()
                .unwrap()
        };
        let key_from_the_slot = |bytes: &[u8], passphrase: &str| {
            let file: VaultFile = serde_json::from_slice(bytes).unwrap();
            crypto::unwrap_key_from_passphrase(&file.slots.iter().find_map(Slot::as_passphrase).unwrap(), passphrase).unwrap()
        };
        let golden = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/s5_export_sample.ferrumvault")).unwrap();
        let export = fixture("prerelease_export_with_full_entry_tombstone.ferrumvault");
        let device = fixture("prerelease_device_vault_with_full_entry_tombstone.ferrumvault");
        let longest = [
            longest_in(&golden, &key_from_the_slot(&golden, "s5-fixture-passphrase-do-not-reuse")),
            longest_in(&export, &key_from_the_slot(&export, PRERELEASE_PASSPHRASE)),
            longest_in(&device, &crypto::VaultKey::from_bytes([0x42; crypto::KEY_LEN])),
        ];
        // Sixteen and thirty-two characters: ten and twenty bytes.
        assert_eq!(longest, [16, 32, 32]);
        assert!(longest.iter().all(|characters| characters * 8 < MAX_SECRET_CHARS));
    }
}
