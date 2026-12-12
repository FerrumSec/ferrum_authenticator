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
    /// Unix seconds; decides merge precedence (see [`merge_entries`]).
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
    /// Derives nothing and allocates nothing, so that it can be asked
    /// before a key is derived.
    pub fn check_exportable(&self) -> Result<(), VaultError> {
        if self.entries.len() > MAX_IMPORT_ENTRIES {
            return Err(VaultError::Malformed(EXPORT_TOO_MANY_ENTRIES.to_string()));
        }
        if self.entries.iter().any(|entry| unknown_fields_size(&entry.ext) > MAX_IMPORT_ENTRY_UNKNOWN_BYTES) {
            return Err(VaultError::Malformed(EXPORT_ENTRY_UNKNOWN_FIELDS_TOO_LARGE.to_string()));
        }
        if self.entries.iter().any(|entry| entry.text_field_over_limit().is_some()) {
            return Err(VaultError::Malformed(EXPORT_ENTRY_TEXT_TOO_LONG.to_string()));
        }
        Ok(())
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
/// ([`merge_entries`]) takes the live entries from it and nothing else.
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
/// rule 5): how many accounts were added (restored ones included), updated,
/// or skipped (duplicates kept-as-existing and stale updates).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
}

/// The comparator behind `FORMAT.md` merge rule 2 ("no `id` match, but the
/// same `secret` + `issuer` + `account` is the same account"). Shared by
/// [`merge_entries`] (bulk import) and [`find_duplicate`] (a single
/// not-yet-saved draft, e.g. FR-AC-6's scan-time duplicate check) so the
/// definition of "same account" exists in exactly one place.
fn matches_secret_issuer_account(entry: &Entry, secret: &str, issuer: Option<&str>, account: &str) -> bool {
    #[cfg(test)]
    tests::note_entry_compared();
    entry.secret.expose() == secret && entry.issuer.as_deref() == issuer && entry.account == account
}

/// Finds the first entry in `existing` that is the "same account" as
/// `secret`/`issuer`/`account`, per `FORMAT.md` merge rule 2 — the exact
/// comparator [`merge_entries`] uses internally for its own duplicate
/// detection, exposed here for a caller (ultimately `ffi`'s
/// `VaultHandle::find_duplicate`, FR-AC-6) that wants to check a
/// not-yet-saved draft against the vault *before* calling [`merge_entries`]
/// or `VaultHandle::add_entry`, e.g. to warn "you already have this
/// account" right after a QR scan or hand-typed entry.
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

/// Merges `incoming` — the live entries of an imported file — into
/// `existing`, per `FORMAT.md` §6, and returns the vault as it should be
/// saved together with what happened. **An import adds and restores; it
/// never deletes** (decided 2026-12-11):
///
/// 1. **The incoming entry's `id` is a live entry here.** The one with the
///    newer `updated_at` wins.
/// 2. **No live entry has its `id`, but one has the same `secret` +
///    `issuer` + `account`.** The existing entry is kept and the incoming
///    one is counted as a duplicate (skipped).
/// 3. **Its `id` is an entry that was deleted here** (there is a
///    [`Tombstone`] for it), and rule 2 does not apply. It is restored,
///    whatever the timestamps say: the tombstone is removed and the entry
///    is live again, with its `updated_at` set to `now` if that is later
///    than its own — it changed here, now. Counted as added. (Rule 2 comes
///    first so that an account the user has already added back by hand is
///    not restored a second time beside it.)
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
///    everything it produces, so such an entry is either a duplicate under
///    rule 2 or new.
/// 5. Returns a [`MergeReport`] of what happened, for the import result
///    screen.
///
/// An incoming entry none of rules 1–3 applies to is added.
///
/// Nothing else of `existing` changes: its `vault_id` and everything it
/// carries are returned as they are. Nothing of the imported file other
/// than its live entries (each with its own unknown fields) is taken.
///
/// `now` is the time of the import, in Unix seconds; this crate has no
/// clock.
///
/// # Cost
///
/// Linear in the number of entries: each incoming entry is looked up by id
/// and by account in tables built once ([`merge_state::Live`]), never by
/// walking the vault. It runs with the vault locked against every other
/// call, and an import is a file somebody else made: until 2026-12-11 each
/// incoming entry was compared with every live one, and a 5,000-account
/// file of long, nearly equal names held the vault for seconds.
pub fn merge_entries(existing: &VaultContents, incoming: &[Entry], now: i64) -> (VaultContents, MergeReport) {
    let mut report = MergeReport::default();
    let mut live = merge_state::Live::of(&existing.entries);
    let deleted_here: HashSet<Uuid> = existing.tombstones.iter().map(|tombstone| tombstone.id).collect();
    let mut restored: HashSet<Uuid> = HashSet::new();

    for inc in incoming {
        // Rule 1: match by id against a live entry. Newer `updated_at`
        // wins.
        if let Some(position) = live.position_of(inc.id) {
            if inc.updated_at > live.updated_at(position) {
                live.replace(position, inc);
                report.updated += 1;
            } else {
                report.skipped += 1;
            }
            continue;
        }

        // Rule 2: no live id match — the same secret/issuer/account as a
        // live entry is a duplicate. The same definition of "same account"
        // as `find_duplicate`'s (`merge_state::Account`), asked of a table
        // instead of every entry in turn.
        if live.has_account_of(inc) {
            report.skipped += 1;
            continue;
        }

        // Rule 3: the entry was deleted here, and the file being imported
        // still has it. Importing it is how the user asks for it back.
        // (Its id is live from here on, so a second copy of it in the same
        // file meets rule 1, not this.)
        let mut entry = inc.clone();
        if deleted_here.contains(&inc.id) {
            restored.insert(inc.id);
            entry.updated_at = entry.updated_at.max(now);
        }

        // New here (or restored): added.
        live.add(entry, inc);
        report.added += 1;
    }

    // Everything of `existing` but its entries is returned as it is — and
    // its tombstones too, except those of the entries that came back.
    let mut tombstones = existing.tombstones.clone();
    if !restored.is_empty() {
        tombstones.retain(|tombstone| !restored.contains(&tombstone.id));
    }
    let result = VaultContents {
        vault_id: existing.vault_id,
        entries: live.into_entries(),
        tombstones,
        carried: existing.carried.clone(),
    };

    (result, report)
}

/// The live entries of a vault while an import is merged into it, with the
/// two tables that make every lookup a single step.
///
/// A module of its own so that the merge above *cannot* walk the entries:
/// the list is private here, and what this module offers is a lookup by id,
/// a lookup by account, and ways to change one entry. That an import costs
/// time in proportion to its size, not to its size times the vault's, is
/// then a property of this interface rather than of how carefully the loop
/// was written.
mod merge_state {
    use super::{Entry, HashMap, Uuid};

    /// What makes two entries "the same account" (`FORMAT.md` §6 rule 2):
    /// the same secret, issuer and account name — exactly what
    /// `matches_secret_issuer_account` compares. Borrowed from the entries
    /// themselves: no copy of a secret is made to index it. (The table
    /// hashes it with a key that is random per table, as every `HashMap`
    /// does, so a file cannot be written to make the lookups slow.)
    #[derive(PartialEq, Eq, Hash)]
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

    pub(super) struct Live<'a> {
        /// The entries as the merged vault will have them.
        entries: Vec<Entry>,
        /// For each of `entries`, the entry it is a copy of — in the vault
        /// being merged into, or in the import — whose secret, issuer and
        /// account it therefore has: what its `Account` borrows from.
        copied_from: Vec<&'a Entry>,
        /// The position of the first live entry with each id.
        by_id: HashMap<Uuid, usize>,
        /// How many live entries are each account.
        accounts: HashMap<Account<'a>, usize>,
    }

    impl<'a> Live<'a> {
        /// The live entries of `existing`, copied, and indexed. One step
        /// for each of them.
        pub(super) fn of(existing: &'a [Entry]) -> Self {
            let mut live = Live {
                entries: Vec::with_capacity(existing.len()),
                copied_from: Vec::with_capacity(existing.len()),
                by_id: HashMap::with_capacity(existing.len()),
                accounts: HashMap::with_capacity(existing.len()),
            };
            for entry in existing {
                live.add(entry.clone(), entry);
            }
            live
        }

        /// Where the live entry with this id is, if there is one.
        pub(super) fn position_of(&self, id: Uuid) -> Option<usize> {
            step();
            self.by_id.get(&id).copied()
        }

        /// The `updated_at` of the entry at `position`.
        pub(super) fn updated_at(&self, position: usize) -> i64 {
            step();
            self.entries[position].updated_at
        }

        /// Whether a live entry has the same secret, issuer and account as
        /// `entry`.
        pub(super) fn has_account_of(&self, entry: &Entry) -> bool {
            step();
            self.accounts.contains_key(&Account::of(entry))
        }

        /// Puts a copy of `with` in the place of the entry at `position`
        /// (which is dropped, and its secret wiped with it).
        pub(super) fn replace(&mut self, position: usize, with: &'a Entry) {
            step();
            let was = Account::of(self.copied_from[position]);
            if let Some(count) = self.accounts.get_mut(&was) {
                *count -= 1;
                if *count == 0 {
                    self.accounts.remove(&was);
                }
            }
            *self.accounts.entry(Account::of(with)).or_insert(0) += 1;
            self.copied_from[position] = with;
            self.entries[position] = with.clone();
        }

        /// Adds `entry`, which is a copy of `copy_of` (but for its
        /// `updated_at`), after the others.
        pub(super) fn add(&mut self, entry: Entry, copy_of: &'a Entry) {
            step();
            self.by_id.entry(entry.id).or_insert(self.entries.len());
            *self.accounts.entry(Account::of(copy_of)).or_insert(0) += 1;
            self.copied_from.push(copy_of);
            self.entries.push(entry);
        }

        pub(super) fn into_entries(self) -> Vec<Entry> {
            self.entries
        }
    }

    /// One lookup or one change. Counted in test builds, so that a test can
    /// say how much work a merge did without timing it.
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

    #[test]
    fn merge_rule1_newer_updated_at_wins_by_id() {
        let id = Uuid::new_v4();
        let existing = vault_of(vec![entry(id, "Example", "alice@example.com", "SECRETAAAA", 100)]);
        let mut newer = existing.entries[0].clone();
        newer.account = "alice-new@example.com".to_string();
        newer.updated_at = 200;

        let (merged, report) = merge_entries(&existing, std::slice::from_ref(&newer), NOW);
        assert_eq!(merged.entries, vec![newer], "taken as it is — an update is not re-stamped");
        assert_eq!(report, MergeReport { added: 0, updated: 1, skipped: 0 });
    }

    #[test]
    fn merge_rule1_older_updated_at_is_skipped() {
        let id = Uuid::new_v4();
        let existing = vault_of(vec![entry(id, "Example", "alice@example.com", "SECRETAAAA", 200)]);
        let mut older = existing.entries[0].clone();
        older.account = "alice-old@example.com".to_string();
        older.updated_at = 100;

        let (merged, report) = merge_entries(&existing, &[older], NOW);
        assert_eq!(merged, existing);
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });
    }

    #[test]
    fn merge_rule2_no_id_match_same_secret_issuer_account_is_duplicate() {
        let existing = vault_of(vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)]);
        // Different id, but same secret/issuer/account.
        let incoming = entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 500);

        let (merged, report) = merge_entries(&existing, &[incoming], NOW);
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

        let (merged, report) = merge_entries(&existing, std::slice::from_ref(&from_the_backup), NOW);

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

        let (merged, report) = merge_entries(&existing, std::slice::from_ref(&edited_later), NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(merged.entries, vec![edited_later]);
        assert!(merged.tombstones.is_empty());
    }

    #[test]
    fn merge_rule3_does_not_restore_beside_a_copy_the_user_already_added_back() {
        // Deleted, then added again by hand (a new id, the same account).
        // The old backup's copy is that same account: a duplicate under
        // rule 2, not a second entry.
        let old_id = Uuid::new_v4();
        let added_back = entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 900);
        let mut existing = vault_of(vec![added_back]);
        existing.tombstones.push(Tombstone { id: old_id, deleted_at: 500 });

        let from_the_backup = entry(old_id, "Example", "alice@example.com", "SECRETAAAA", 100);
        let (merged, report) = merge_entries(&existing, &[from_the_backup], NOW);

        assert_eq!(merged, existing, "nothing changes — the marker for the old id included");
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });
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
        let (merged, report) = merge_entries(&existing, &imported.entries, NOW);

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
        let (merged, report) = merge_entries(&existing, std::slice::from_ref(&again), NOW);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(merged.entries, vec![again], "a new id matched no marker, so it is taken as it is");
        assert_eq!(merged.tombstones, existing.tombstones, "the old marker is a different id and stays");
    }

    #[test]
    fn merge_new_entry_with_no_match_at_all_is_added() {
        let existing = vault_of(vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)]);
        let new_entry = entry(Uuid::new_v4(), "Other", "carol@example.com", "SECRETBBBB", 50);

        let (merged, report) = merge_entries(&existing, std::slice::from_ref(&new_entry), NOW);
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
        let (merged, _) = merge_entries(&existing, &[incoming], NOW);

        assert_eq!(merged.vault_id, existing.vault_id);
        assert_eq!(merged.tombstones, existing.tombstones);
        assert_eq!(merged.carried, existing.carried);
        assert_eq!(merged.entries.len(), 2);
    }

    // ---- find_duplicate (FR-AC-6), independent of merge_entries ---------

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

        let mut newer_update = existing.entries[1].clone();
        newer_update.updated_at = 999;
        newer_update.note = Some("updated".to_string());

        let stale_for_keep = {
            let mut e = existing.entries[0].clone();
            e.updated_at = 1; // older than existing -> skipped
            e.account = "stale@example.com".to_string();
            e
        };

        let brand_new = entry(Uuid::new_v4(), "New", "new@example.com", "SECRETNEW00", 1);
        let restored = entry(deleted_id, "Back", "back@example.com", "SECRETBACK0", 2);

        let (merged, report) =
            merge_entries(&existing, &[newer_update.clone(), stale_for_keep, brand_new.clone(), restored], NOW);

        assert_eq!(report, MergeReport { added: 2, updated: 1, skipped: 1 });
        assert!(merged.entries.contains(&newer_update));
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
        let (merged, report) = merge_entries(&existing, &imported.entries, 10_000);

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
        /// Lookups and changes `merge_state::Live` has made on this thread.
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

    // ---- 2. A merge looks entries up; it does not walk the vault ----------

    /// The merge as it was until 2026-12-11, kept here to say what the
    /// outcome of a merge *is*: each incoming entry compared with every
    /// live one. (With one change that only shows on a vault holding two
    /// tombstones for one id, which no vault this crate opens does: a
    /// restore removes them all.)
    fn merge_by_scanning(existing: &VaultContents, incoming: &[Entry], now: i64) -> (VaultContents, MergeReport) {
        let mut result = existing.clone();
        let mut report = MergeReport::default();
        for inc in incoming {
            if let Some(idx) = result.entries.iter().position(|e| e.id == inc.id) {
                if inc.updated_at > result.entries[idx].updated_at {
                    result.entries[idx] = inc.clone();
                    report.updated += 1;
                } else {
                    report.skipped += 1;
                }
                continue;
            }
            if find_duplicate(&result.entries, inc.secret.expose(), inc.issuer.as_deref(), &inc.account).is_some() {
                report.skipped += 1;
                continue;
            }
            let mut entry = inc.clone();
            if result.tombstones.iter().any(|t| t.id == inc.id) {
                result.tombstones.retain(|t| t.id != inc.id);
                entry.updated_at = entry.updated_at.max(now);
            }
            result.entries.push(entry);
            report.added += 1;
        }
        (result, report)
    }

    /// A vault of `live` accounts and `deleted` tombstones, and an import
    /// of `incoming` entries that between them meet every rule: a quarter
    /// are newer copies of live entries, a quarter older copies, a quarter
    /// the same account under another id or a deleted entry coming back,
    /// and a quarter new. Every secret and issuer is the same and the
    /// account names differ only at the end — the shape that made the old
    /// merge slowest.
    fn a_vault_and_an_import(live: usize, deleted: usize, incoming: usize) -> (VaultContents, Vec<Entry>) {
        let id = |kind: u128, n: usize| Uuid::from_u128((kind << 64) | n as u128);
        let named = |id: Uuid, n: usize, updated_at: i64| {
            entry(id, "The same issuer for all of them", &format!("an account name that is long {n:08}"), "JBSWY3DPEHPK3PXP", updated_at)
        };

        let mut vault = VaultContents::with_entries(Uuid::from_u128(7), (0..live).map(|n| named(id(1, n), n, 100)).collect());
        vault.tombstones = (0..deleted).map(|n| Tombstone { id: id(2, n), deleted_at: 50 }).collect();

        let import = (0..incoming)
            .map(|n| match n % 4 {
                0 => named(id(1, n % live.max(1)), n % live.max(1), 200),
                1 => named(id(1, n % live.max(1)), n % live.max(1), 50),
                2 if n % 8 == 2 => named(id(3, n), n % live.max(1), 100),
                2 => named(id(2, n % deleted.max(1)), live + incoming + n, 10),
                _ => named(id(4, n), live + n, 100),
            })
            .collect();
        (vault, import)
    }

    #[test]
    fn a_merge_looks_each_entry_up_and_compares_none_with_another() {
        for size in [250usize, 1_000, 4_000] {
            let (vault, import) = a_vault_and_an_import(size, size / 4, size);

            let ((merged, report), steps, compared) = work_done_by(|| merge_entries(&vault, &import, 1_000));

            // No entry was compared with another — the old merge made
            // `size × size / 2` such comparisons here, each of two strings
            // that agree for their first thirty characters.
            assert_eq!(compared, 0, "{size} entries");
            // And the work is so much per entry: one step to index each
            // live entry, and at most three for each incoming one (its id
            // looked up; then its time compared and perhaps replaced, or
            // its account looked up and perhaps added).
            assert!(steps <= vault.entries.len() + 3 * import.len(), "{size} entries: {steps} steps");
            assert!(steps >= vault.entries.len() + import.len(), "{size} entries: {steps} steps");

            // It did all four things, and what it did is what the merge
            // has always done.
            assert!(report.added > 0 && report.updated > 0 && report.skipped > 0, "{report:?}");
            assert_eq!(report.added + report.updated + report.skipped, import.len());
            assert!(merged.tombstones.len() < vault.tombstones.len(), "some came back");
            let (by_scanning, compared_by_scanning) = {
                let (outcome, _, compared) = work_done_by(|| merge_by_scanning(&vault, &import, 1_000));
                (outcome, compared)
            };
            assert_eq!((merged, report), by_scanning, "{size} entries");
            assert!(compared_by_scanning > size * size / 16, "the old way really was quadratic: {compared_by_scanning}");
        }
    }

    #[test]
    fn the_merge_cannot_reach_the_entries_except_one_at_a_time() {
        // By construction, not by counting: the list of live entries is
        // private to `merge_state`, which offers no way to walk it. These
        // are all the ways in. (Adding one that hands the list out would
        // compile; it would also be the place to look.)
        let existing = [entry(Uuid::from_u128(1), "Example", "alice", "JBSWY3DPEHPK3PXP", 10)];
        let other = entry(Uuid::from_u128(1), "Example", "alice again", "JBSWY3DPEHPK3PXP", 20);
        let added = entry(Uuid::from_u128(2), "Example", "bob", "KRSXG5CTMVRXEZLU", 30);

        let mut live = merge_state::Live::of(&existing);
        let position: Option<usize> = live.position_of(Uuid::from_u128(1));
        assert_eq!(position, Some(0));
        assert_eq!(live.position_of(Uuid::from_u128(2)), None);
        let _: i64 = live.updated_at(0);
        assert!(live.has_account_of(&existing[0]) && !live.has_account_of(&other));

        // Replacing an entry moves it from one account to the other in the
        // table; adding one adds its account and its id.
        live.replace(0, &other);
        assert!(!live.has_account_of(&existing[0]) && live.has_account_of(&other));
        live.add(added.clone(), &added);
        assert_eq!(live.position_of(Uuid::from_u128(2)), Some(1));
        assert!(live.has_account_of(&added));
        assert_eq!(live.into_entries(), vec![other, added]);
    }

    #[test]
    fn restoring_an_entry_removes_every_tombstone_it_had() {
        // A vault with two tombstones for one id is a contradiction this
        // crate no longer opens a file into (`settle_ids`), and never
        // makes. Handed one all the same, a merge does not leave half of
        // it: the entry that comes back is live and not also deleted.
        let id = Uuid::from_u128(9);
        let mut vault = VaultContents::new(Uuid::new_v4());
        vault.tombstones = vec![
            Tombstone { id, deleted_at: 5 },
            Tombstone { id: Uuid::from_u128(10), deleted_at: 6 },
            Tombstone { id, deleted_at: 7 },
        ];
        let (merged, report) = merge_entries(&vault, &[entry(id, "Example", "alice", "JBSWY3DPEHPK3PXP", 1)], 100);
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(merged.tombstones, vec![Tombstone { id: Uuid::from_u128(10), deleted_at: 6 }]);
        assert_eq!(merged.entries[0].updated_at, 100);
    }

    fn small_entry() -> impl Strategy<Value = Entry> {
        (0u128..6, proptest::option::of("[AB]"), "[xy]", proptest::sample::select(vec!["JBSWY3DPEHPK3PXP", "KRSXG5CTMVRXEZLU"]), 0i64..6)
            .prop_map(|(id, issuer, account, secret, updated_at)| {
                let mut e = entry(Uuid::from_u128(id), "", &account, secret, updated_at);
                e.issuer = issuer;
                e
            })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4000))]

        /// Whatever is merged into whatever, the outcome is the one the
        /// merge had when it compared every entry with every other: the
        /// same vault, entry for entry and in the same order, and the same
        /// counts. The ids, accounts and times are drawn from so few that
        /// every rule, and every way two rules can meet, comes up — the
        /// same id live twice, an id live and deleted, the same account
        /// arriving twice in one file, a replaced entry changing which
        /// account it is.
        #[test]
        fn a_merge_has_the_outcome_it_had_when_it_compared_every_entry_with_every_other(
            live in proptest::collection::vec(small_entry(), 0..7),
            deleted in proptest::collection::btree_map(0u128..8, 0i64..6, 0..4),
            incoming in proptest::collection::vec(small_entry(), 0..9),
            now in 0i64..8,
        ) {
            let mut vault = VaultContents::with_entries(Uuid::from_u128(77), live);
            vault.tombstones = deleted.into_iter().map(|(id, deleted_at)| Tombstone { id: Uuid::from_u128(id), deleted_at }).collect();
            vault.carried.payload_fields.insert("later".to_string(), serde_json::json!(1));

            proptest::prop_assert_eq!(merge_entries(&vault, &incoming, now), merge_by_scanning(&vault, &incoming, now));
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
