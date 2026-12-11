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

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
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

/// The largest file an import reads, in bytes: 8 MiB. Checked before the
/// file is parsed at all.
pub const MAX_IMPORT_BYTES: usize = 8 * 1024 * 1024;

/// The most accounts one import may yield. Checked before anything is
/// merged into the vault. For a `.ferrumvault` file this counts every entry
/// in the payload, tombstones included.
pub const MAX_IMPORT_ENTRIES: usize = 5_000;

/// The one message for an import over [`MAX_IMPORT_BYTES`]. Fixed text,
/// like the two below: nothing from the file is ever quoted in it.
pub const IMPORT_TOO_LARGE: &str = "the import is larger than the 8 MiB limit";

/// The one message for an import over [`MAX_IMPORT_ENTRIES`].
pub const IMPORT_TOO_MANY_ENTRIES: &str = "the import holds more than the limit of 5,000 accounts";

/// The one message for a passphrase slot whose Argon2id parameters the
/// `crypto` crate refuses to derive a key with.
pub const IMPORT_KDF_PARAMS_REFUSED: &str =
    "the file's passphrase slot asks for Argon2id parameters this app does not accept";

/// Everything that can go wrong opening or sealing a vault file. Decryption
/// failures are deliberately coarse (`Tampered`/`WrongPassphrase` never say
/// *which* byte or field was wrong) — see `crypto::CryptoError` for why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("malformed vault file: {0}")]
    Malformed(String),
    #[error("unsupported vault format {0:?} (expected {FORMAT_NAME:?})")]
    UnsupportedFormat(String),
    #[error("unsupported vault version {0} (this build only reads version {CURRENT_VERSION})")]
    UnsupportedVersion(u32),
    #[error("unsupported cipher {0:?} (expected {CIPHER_NAME:?})")]
    UnsupportedCipher(String),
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

/// Every JSON key [`Entry`] itself serializes: the names in `FORMAT.md`
/// §3a's entry table, in the same order as the struct's fields below.
///
/// [`Entry::ext`] is flattened into the same JSON object as these fields,
/// so an `ext` key with one of these names would be written *alongside* the
/// real field (or, for an optional field that is `None` and therefore
/// skipped, *instead of* it). Either way the vault is damaged the moment it
/// is written: a duplicated key or a wrongly typed value makes the next
/// [`open_vault`] fail outright, so the file can never be opened again, and
/// a correctly typed value is worse still — it opens, with a field the
/// entry never had (a `deleted_at` that turns a live entry into a
/// tombstone, say).
///
/// These names are therefore reserved. The seal path
/// ([`seal_vault`]/[`seal_vault_for_export`]) removes them from every
/// entry's `ext` before serializing, so no caller can write such a payload
/// whatever it put in `ext`; the entry's real fields always win.
///
/// `reserved_entry_fields_are_exactly_the_keys_entry_serializes` (in this
/// module's tests) fails if a field is added to [`Entry`] without being
/// added here.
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

/// One vault entry — an account whose codes Ferrum can generate.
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub entry_type: EntryType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub account: String,
    /// Base32 text. Never editable after creation, never logged (I2).
    pub secret: String,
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
    /// Unix seconds; a tombstone, kept for 90 days for future sync. `None`
    /// for a live entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
    /// Unknown fields, preserved verbatim on a round trip (I9) — except a
    /// key named in [`RESERVED_ENTRY_FIELDS`], which is never written.
    #[serde(flatten)]
    pub ext: BTreeMap<String, JsonValue>,
}

/// `entry` exactly as the seal path writes it: a copy with every `ext` key
/// that collides with one of the entry's own serialized fields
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

/// The payload document, once decrypted: `{"schema": 1, "entries": [...]}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultPayload {
    schema: u32,
    entries: Vec<Entry>,
    #[serde(flatten)]
    ext: BTreeMap<String, JsonValue>,
}

/// Validates the fields every reader checks regardless of which key
/// (platform key store vault key, or a passphrase-unwrapped one) will be
/// used to open the payload: the format tag, the version, and the cipher.
fn validate_header(file: &VaultFile) -> Result<(), VaultError> {
    if file.format != FORMAT_NAME {
        return Err(VaultError::UnsupportedFormat(file.format.clone()));
    }
    if file.version != CURRENT_VERSION {
        return Err(VaultError::UnsupportedVersion(file.version));
    }
    if file.cipher != CIPHER_NAME {
        return Err(VaultError::UnsupportedCipher(file.cipher.clone()));
    }
    Ok(())
}

/// Decrypts `file`'s payload under `vault_key`, having already validated
/// the header. Shared by [`open_vault`] and [`open_vault_with_passphrase`]
/// once each has obtained the key by its own means.
fn decrypt_payload(file: &VaultFile, vault_key: &crypto::VaultKey) -> Result<Vec<Entry>, VaultError> {
    let nonce_bytes = BASE64
        .decode(&file.nonce)
        .map_err(|e| VaultError::Malformed(format!("nonce is not valid base64: {e}")))?;
    let nonce: [u8; crypto::NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| VaultError::Malformed("nonce has the wrong length".to_string()))?;
    let ciphertext = BASE64
        .decode(&file.payload)
        .map_err(|e| VaultError::Malformed(format!("payload is not valid base64: {e}")))?;

    let aad = header_aad(&file.format, file.version, file.vault_id, &file.slots, &file.cipher);
    let plaintext = crypto::open(vault_key.as_bytes(), &nonce, &aad, &ciphertext)
        .map_err(|_| VaultError::Tampered)?;

    let payload: VaultPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| VaultError::Malformed(format!("payload is not valid JSON: {e}")))?;
    Ok(payload.entries)
}

/// Seals `entries` for on-device, at-rest storage: `slots` is empty, since
/// the vault key lives only in the platform key store (`FORMAT.md`) — this
/// crate never talks to a key store, so the caller (the shell, via `ffi`)
/// is responsible for keeping `vault_key` safe between calls.
///
/// `vault_id` identifies the vault across re-seals (e.g. for future sync);
/// callers generate one once (`Uuid::new_v4()`) when a vault is first
/// created and pass the same value on every subsequent seal of that vault.
pub fn seal_vault(
    vault_id: Uuid,
    entries: &[Entry],
    vault_key: &crypto::VaultKey,
) -> Result<Vec<u8>, VaultError> {
    seal_vault_with_slots(vault_id, entries, vault_key, Vec::new())
}

/// Seals `entries` for export, under a key that exists only for this one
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
/// The file's shape is unchanged; [`open_vault_with_passphrase`] reads an
/// export sealed this way exactly as it reads one sealed before the change.
///
/// Uses the standard Argon2id parameters
/// ([`crypto::Argon2Params::STANDARD`]) — there is no parameter override
/// in this crate's public API, matching invariant I4.
pub fn seal_vault_for_export(
    vault_id: Uuid,
    entries: &[Entry],
    passphrase: &str,
) -> Result<Vec<u8>, VaultError> {
    let export_key = crypto::VaultKey::generate();
    let wrapped = crypto::wrap_key_with_passphrase(&export_key, passphrase)
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    let slot = Slot::from_passphrase(&wrapped);
    seal_vault_with_slots(vault_id, entries, &export_key, vec![slot])
}

fn seal_vault_with_slots(
    vault_id: Uuid,
    entries: &[Entry],
    vault_key: &crypto::VaultKey,
    slots: Vec<Slot>,
) -> Result<Vec<u8>, VaultError> {
    let payload = VaultPayload {
        schema: PAYLOAD_SCHEMA,
        // The one place entries are serialized for writing: strip any
        // `ext` key that would collide with a real entry field, so that
        // nothing this crate seals can fail to open again (see
        // `RESERVED_ENTRY_FIELDS`).
        entries: entries.iter().map(without_reserved_ext_keys).collect(),
        ext: BTreeMap::new(),
    };
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|e| VaultError::Malformed(format!("failed to serialize payload: {e}")))?;

    let nonce = crypto::random_nonce();
    let aad = header_aad(FORMAT_NAME, CURRENT_VERSION, vault_id, &slots, CIPHER_NAME);
    let ciphertext = crypto::seal(vault_key.as_bytes(), &nonce, &aad, &payload_bytes)
        .map_err(|e| VaultError::Malformed(format!("failed to seal payload: {e}")))?;

    let file = VaultFile {
        format: FORMAT_NAME.to_string(),
        version: CURRENT_VERSION,
        vault_id,
        slots,
        cipher: CIPHER_NAME.to_string(),
        nonce: BASE64.encode(nonce),
        payload: BASE64.encode(ciphertext),
        ext: BTreeMap::new(),
    };

    serde_json::to_vec(&file).map_err(|e| VaultError::Malformed(format!("failed to serialize file: {e}")))
}

/// Opens an at-rest vault file (`slots` expected empty) with the vault key
/// the caller already obtained from the platform key store.
///
/// Rejects an unknown `version` outright (I9) rather than guessing at a
/// different layout; any header tampering (a swapped slot, a swapped
/// cipher name, etc., since those are authenticated together with the
/// payload) or ciphertext tampering fails the same way as a wrong key:
/// [`VaultError::Tampered`], never a silently wrong set of entries.
pub fn open_vault(bytes: &[u8], vault_key: &crypto::VaultKey) -> Result<Vec<Entry>, VaultError> {
    let file: VaultFile = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::Malformed(format!("not valid vault JSON: {e}")))?;
    validate_header(&file)?;
    decrypt_payload(&file, vault_key)
}

/// Opens an export file using `passphrase`: finds the `passphrase` slot,
/// unwraps the file's payload key from it (the export's own key — see
/// [`seal_vault_for_export`]), and decrypts the payload. Fails closed
/// on a wrong passphrase or a tampered slot/payload — [`VaultError::WrongPassphrase`]
/// covers both "wrong passphrase" and "export file is corrupted", since
/// distinguishing them is itself information an attacker could use.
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
///    with more than [`MAX_IMPORT_ENTRIES`] (5,000) entries, tombstones
///    included, is [`VaultError::Malformed`] with
///    [`IMPORT_TOO_MANY_ENTRIES`].
///
/// [`open_vault`] has none of these: it reads the on-device vault, which
/// has no passphrase slot and is never refused for its size.
pub fn open_vault_with_passphrase(bytes: &[u8], passphrase: &str) -> Result<Vec<Entry>, VaultError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(VaultError::Malformed(IMPORT_TOO_LARGE.to_string()));
    }

    let file: VaultFile = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::Malformed(format!("not valid vault JSON: {e}")))?;
    validate_header(&file)?;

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

    let entries = decrypt_payload(&file, &vault_key).map_err(|e| match e {
        VaultError::Tampered => VaultError::WrongPassphrase,
        other => other,
    })?;

    if entries.len() > MAX_IMPORT_ENTRIES {
        return Err(VaultError::Malformed(IMPORT_TOO_MANY_ENTRIES.to_string()));
    }
    Ok(entries)
}

// ---------------------------------------------------------------------
// Merge rules on import (FORMAT.md)
// ---------------------------------------------------------------------

/// Counts reported back to an import flow's result screen (`FORMAT.md`
/// rule 5): how many entries were added, updated, or skipped (duplicates
/// kept-as-existing, stale updates, and tombstones that didn't apply).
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
    entry.secret == secret && entry.issuer.as_deref() == issuer && entry.account == account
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

/// Merges `incoming` into `existing`, per `FORMAT.md`'s merge rules:
///
/// 1. Match by `id`. The entry with the newer `updated_at` wins.
/// 2. No `id` match, but same `secret` + `issuer` + `account`: keep the
///    existing entry, count a duplicate.
/// 3. A tombstone (`deleted_at` set) newer than its matching entry deletes
///    it; an older tombstone is ignored.
/// 4. Entries imported from a third-party app always get a new `id` —
///    **this is the caller's responsibility**, applied *before* calling
///    this function (a plain, pure function over two entry lists has no
///    way to know whether `incoming` came from another Ferrum vault file
///    or a third-party importer). The future `import` crate assigns fresh
///    `Uuid::new_v4()` ids to third-party entries before merging them in.
/// 5. Returns a [`MergeReport`] of what happened, for the import result
///    screen.
///
/// An incoming tombstone with no matching existing entry at all (neither
/// by `id` nor by secret/issuer/account) has nothing to delete — it is
/// counted as skipped, not inserted as a dangling tombstone.
pub fn merge_entries(existing: &[Entry], incoming: &[Entry]) -> (Vec<Entry>, MergeReport) {
    let mut result: Vec<Entry> = existing.to_vec();
    let mut report = MergeReport::default();

    for inc in incoming {
        if let Some(idx) = result.iter().position(|e| e.id == inc.id) {
            // Rule 1 / Rule 3: match by id. Newer `updated_at` wins,
            // whether or not either side is a tombstone — a tombstone is
            // just an entry whose `deleted_at` happens to be set, and "the
            // entry with the newer `updated_at` wins" already describes
            // exactly what rule 3 asks for.
            if inc.updated_at > result[idx].updated_at {
                result[idx] = inc.clone();
                report.updated += 1;
            } else {
                report.skipped += 1;
            }
            continue;
        }

        // Rule 2: no id match — same secret/issuer/account is a duplicate.
        // Shares its comparator with `find_duplicate` rather than redefining
        // "same account" a second time.
        let duplicate = find_duplicate(&result, &inc.secret, inc.issuer.as_deref(), &inc.account).is_some();
        if duplicate {
            report.skipped += 1;
            continue;
        }

        // An orphan tombstone (nothing locally to delete) is a no-op, not
        // a new dead entry.
        if inc.deleted_at.is_some() {
            report.skipped += 1;
            continue;
        }

        result.push(inc.clone());
        report.added += 1;
    }

    (result, report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn entry(id: Uuid, issuer: &str, account: &str, secret: &str, updated_at: i64) -> Entry {
        Entry {
            id,
            entry_type: EntryType::Totp,
            issuer: Some(issuer.to_string()),
            account: account.to_string(),
            secret: secret.to_string(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: Some(30),
            counter: None,
            note: None,
            favorite: false,
            sort: 0,
            created_at: 1_000,
            updated_at,
            deleted_at: None,
            ext: BTreeMap::new(),
        }
    }

    fn tombstone_of(mut e: Entry, deleted_at: i64) -> Entry {
        e.deleted_at = Some(deleted_at);
        e.updated_at = deleted_at;
        e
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
            secret: "JBSWY3DPEHPK3PXP".to_string(),
            algorithm: Algorithm::Sha256,
            digits: 8,
            period: Some(30),
            counter: Some(7),
            note: Some("a note".to_string()),
            favorite: true,
            sort: 3,
            created_at: 1_000,
            updated_at: 2_000,
            deleted_at: Some(3_000),
            ext: BTreeMap::new(),
        }
    }

    #[test]
    fn reserved_entry_fields_are_exactly_the_keys_entry_serializes() {
        let value = serde_json::to_value(fully_populated_entry()).unwrap();
        let serialized: BTreeSet<&str> = value
            .as_object()
            .expect("an entry serializes to a JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        let reserved: BTreeSet<&str> = RESERVED_ENTRY_FIELDS.iter().copied().collect();

        assert_eq!(
            reserved.len(),
            RESERVED_ENTRY_FIELDS.len(),
            "RESERVED_ENTRY_FIELDS lists a name more than once"
        );
        assert_eq!(
            serialized, reserved,
            "RESERVED_ENTRY_FIELDS must list exactly the JSON keys `Entry` serializes — a field was \
             added to (or removed from) `Entry` without updating the list, which would let an `ext` \
             key shadow it and make a sealed vault unopenable"
        );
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
        let sealed = seal_vault(Uuid::new_v4(), &[colliding.clone(), untouched.clone()], &vault_key).unwrap();
        let opened = open_vault(&sealed, &vault_key).expect("a vault this crate sealed must always open again");

        assert_eq!(opened, vec![without_the_reserved_keys(colliding), untouched]);
    }

    #[test]
    fn seal_never_lets_an_ext_key_fill_in_an_absent_optional_field() {
        // The quiet variant of the same bug: `entry()` leaves `note`,
        // `counter` and `deleted_at` as `None`, so they are skipped on
        // serialization — and correctly typed `ext` values under those
        // names would be read back *as* those fields, with no error at all.
        let mut e = entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 100);
        e.ext.insert("deleted_at".to_string(), serde_json::json!(1));
        e.ext.insert("note".to_string(), serde_json::json!("injected"));
        e.ext.insert("counter".to_string(), serde_json::json!(99));

        let as_is: Entry = serde_json::from_slice(&serde_json::to_vec(&e).unwrap()).unwrap();
        assert_eq!(
            as_is.deleted_at,
            Some(1),
            "precondition: serialized as it stands, the `ext` key would turn a live entry into a tombstone"
        );

        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), std::slice::from_ref(&e), &vault_key).unwrap();
        let opened = open_vault(&sealed, &vault_key).unwrap();

        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].deleted_at, None, "the entry must still be live");
        assert_eq!(opened[0].note, None);
        assert_eq!(opened[0].counter, None);
        assert!(opened[0].ext.is_empty());
        assert_eq!(opened[0].id, e.id);
        assert_eq!(opened[0].secret, e.secret);
    }

    #[test]
    fn export_seal_drops_colliding_ext_keys_too() {
        // `seal_vault_for_export` shares the seal path with `seal_vault`;
        // this pins that an export can't be made unopenable either.
        let colliding = entry_with_colliding_ext();
        let sealed =
            seal_vault_for_export(Uuid::new_v4(), std::slice::from_ref(&colliding), "correct horse battery staple")
                .unwrap();
        let opened = open_vault_with_passphrase(&sealed, "correct horse battery staple")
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

        let sealed = seal_vault(vault_id, &entries, &vault_key).unwrap();
        let opened = open_vault(&sealed, &vault_key).unwrap();

        assert_eq!(opened, entries);
    }

    #[test]
    fn vault_round_trip_at_rest_has_empty_slots() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), &[], &vault_key).unwrap();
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

        let sealed = seal_vault_for_export(vault_id, &entries, "correct horse battery staple").unwrap();

        let file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        assert_eq!(file.slots.len(), 1);
        assert_eq!(file.slots[0].slot_type, "passphrase");

        let opened = open_vault_with_passphrase(&sealed, "correct horse battery staple").unwrap();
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

        let entries = open_vault_with_passphrase(&bytes, "s5-fixture-passphrase-do-not-reuse")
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
            open_vault_with_passphrase(&bytes, "wrong passphrase"),
            Err(VaultError::WrongPassphrase)
        );
    }

    #[test]
    fn export_wrong_passphrase_fails_cleanly() {
        let sealed = seal_vault_for_export(Uuid::new_v4(), &[], "right passphrase").unwrap();
        let result = open_vault_with_passphrase(&sealed, "wrong passphrase");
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
        let first = seal_vault_for_export(vault_id, &entries, passphrase).unwrap();
        let second = seal_vault_for_export(vault_id, &entries, passphrase).unwrap();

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
        assert_eq!(open_vault(&first, &first_key).unwrap(), entries);
        assert_eq!(open_vault(&second, &second_key).unwrap(), entries);
        assert_eq!(open_vault(&first, &second_key), Err(VaultError::Tampered));
        assert_eq!(open_vault(&second, &first_key), Err(VaultError::Tampered));
    }

    #[test]
    fn at_rest_file_opened_with_wrong_key_fails_cleanly() {
        let vault_key = crypto::VaultKey::generate();
        let wrong_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), &[], &vault_key).unwrap();
        let result = open_vault(&sealed, &wrong_key);
        assert_eq!(result, Err(VaultError::Tampered));
    }

    #[test]
    fn at_rest_file_has_no_passphrase_slot_to_open_with_a_passphrase() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), &[], &vault_key).unwrap();
        let result = open_vault_with_passphrase(&sealed, "anything");
        assert_eq!(result, Err(VaultError::NoPassphraseSlot));
    }

    // ---- Tamper tests at the vault-file level ---------------------------

    #[test]
    fn tampered_payload_byte_fails_to_open() {
        let vault_key = crypto::VaultKey::generate();
        let entries = vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 1)];
        let sealed = seal_vault(Uuid::new_v4(), &entries, &vault_key).unwrap();

        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        // Flip a byte in the middle of the base64 payload text.
        let mut payload_bytes = file.payload.into_bytes();
        let mid = payload_bytes.len() / 2;
        payload_bytes[mid] = if payload_bytes[mid] == b'A' { b'B' } else { b'A' };
        file.payload = String::from_utf8(payload_bytes).unwrap();

        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(open_vault(&tampered, &vault_key), Err(VaultError::Tampered));
    }

    #[test]
    fn tampered_nonce_fails_to_open() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), &[], &vault_key).unwrap();

        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        let mut nonce_bytes = file.nonce.into_bytes();
        let mid = nonce_bytes.len() / 2;
        nonce_bytes[mid] = if nonce_bytes[mid] == b'A' { b'B' } else { b'A' };
        file.nonce = String::from_utf8(nonce_bytes).unwrap();

        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(open_vault(&tampered, &vault_key), Err(VaultError::Tampered));
    }

    #[test]
    fn tampered_header_field_fails_to_open() {
        // Swapping an authenticated header field (here: `vault_id`) must
        // be caught even though `vault_id` has nothing to do with the
        // cipher itself — this is exactly what authenticating the header
        // alongside the payload is for (`FORMAT.md`).
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), &[], &vault_key).unwrap();

        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        file.vault_id = Uuid::new_v4();

        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(open_vault(&tampered, &vault_key), Err(VaultError::Tampered));
    }

    #[test]
    fn corrupted_header_json_fails_cleanly_not_a_panic() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), &[], &vault_key).unwrap();
        let mut corrupted = sealed.clone();
        // Truncate the file mid-header — this must be a clean error, never
        // a panic, since a corrupted file is exactly what this test
        // simulates (accidental truncation, a bad transfer, disk damage).
        corrupted.truncate(10);
        let result = open_vault(&corrupted, &vault_key);
        assert!(matches!(result, Err(VaultError::Malformed(_))));
    }

    #[test]
    fn garbage_bytes_fail_cleanly_not_a_panic() {
        let vault_key = crypto::VaultKey::generate();
        let result = open_vault(b"not json at all", &vault_key);
        assert!(matches!(result, Err(VaultError::Malformed(_))));
    }

    #[test]
    fn unknown_version_is_rejected() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), &[], &vault_key).unwrap();
        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        file.version = 999;
        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(open_vault(&tampered, &vault_key), Err(VaultError::UnsupportedVersion(999)));
    }

    #[test]
    fn unsupported_format_name_is_rejected() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), &[], &vault_key).unwrap();
        let mut file: VaultFile = serde_json::from_slice(&sealed).unwrap();
        file.format = "some-other-vault-format".to_string();
        let tampered = serde_json::to_vec(&file).unwrap();
        assert_eq!(
            open_vault(&tampered, &vault_key),
            Err(VaultError::UnsupportedFormat("some-other-vault-format".to_string()))
        );
    }

    #[test]
    fn vault_file_preserves_unknown_top_level_fields_on_round_trip() {
        let vault_key = crypto::VaultKey::generate();
        let sealed = seal_vault(Uuid::new_v4(), &[], &vault_key).unwrap();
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

    // ---- Merge rules, each exercised independently -----------------------

    #[test]
    fn merge_rule1_newer_updated_at_wins_by_id() {
        let id = Uuid::new_v4();
        let existing = vec![entry(id, "Example", "alice@example.com", "SECRETAAAA", 100)];
        let mut newer = existing[0].clone();
        newer.account = "alice-new@example.com".to_string();
        newer.updated_at = 200;

        let (merged, report) = merge_entries(&existing, &[newer.clone()]);
        assert_eq!(merged, vec![newer]);
        assert_eq!(report, MergeReport { added: 0, updated: 1, skipped: 0 });
    }

    #[test]
    fn merge_rule1_older_updated_at_is_skipped() {
        let id = Uuid::new_v4();
        let existing = vec![entry(id, "Example", "alice@example.com", "SECRETAAAA", 200)];
        let mut older = existing[0].clone();
        older.account = "alice-old@example.com".to_string();
        older.updated_at = 100;

        let (merged, report) = merge_entries(&existing, &[older]);
        assert_eq!(merged, existing);
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });
    }

    #[test]
    fn merge_rule2_no_id_match_same_secret_issuer_account_is_duplicate() {
        let existing = vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)];
        // Different id, but same secret/issuer/account.
        let incoming = entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 500);

        let (merged, report) = merge_entries(&existing, &[incoming]);
        assert_eq!(merged, existing, "existing entry is kept, not overwritten");
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });
    }

    #[test]
    fn merge_rule3_newer_tombstone_deletes_matching_entry() {
        let id = Uuid::new_v4();
        let existing = vec![entry(id, "Example", "alice@example.com", "SECRETAAAA", 100)];
        let tombstone = tombstone_of(existing[0].clone(), 200);

        let (merged, report) = merge_entries(&existing, std::slice::from_ref(&tombstone));
        assert_eq!(merged, vec![tombstone]);
        assert_eq!(report, MergeReport { added: 0, updated: 1, skipped: 0 });
    }

    #[test]
    fn merge_rule3_older_tombstone_is_ignored() {
        let id = Uuid::new_v4();
        let existing = vec![entry(id, "Example", "alice@example.com", "SECRETAAAA", 500)];
        let stale_tombstone = tombstone_of(existing[0].clone(), 100);

        let (merged, report) = merge_entries(&existing, &[stale_tombstone]);
        assert_eq!(merged, existing, "the live entry must survive a stale tombstone");
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });
    }

    #[test]
    fn merge_orphan_tombstone_with_no_match_is_skipped_not_inserted() {
        let existing: Vec<Entry> = vec![];
        let orphan_tombstone = tombstone_of(
            entry(Uuid::new_v4(), "Ghost", "nobody@example.com", "GHOSTSECRET", 100),
            150,
        );

        let (merged, report) = merge_entries(&existing, &[orphan_tombstone]);
        assert!(merged.is_empty());
        assert_eq!(report, MergeReport { added: 0, updated: 0, skipped: 1 });
    }

    #[test]
    fn merge_new_entry_with_no_match_at_all_is_added() {
        let existing = vec![entry(Uuid::new_v4(), "Example", "alice@example.com", "SECRETAAAA", 100)];
        let new_entry = entry(Uuid::new_v4(), "Other", "carol@example.com", "SECRETBBBB", 50);

        let (merged, report) = merge_entries(&existing, std::slice::from_ref(&new_entry));
        assert_eq!(merged.len(), 2);
        assert!(merged.contains(&new_entry));
        assert_eq!(report, MergeReport { added: 1, updated: 0, skipped: 0 });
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
        let existing = vec![
            entry(keep_id, "Keep", "keep@example.com", "SECRETKEEP0", 500),
            entry(update_id, "Update", "update@example.com", "SECRETUPD00", 100),
        ];

        let mut newer_update = existing[1].clone();
        newer_update.updated_at = 999;
        newer_update.note = Some("updated".to_string());

        let stale_for_keep = {
            let mut e = existing[0].clone();
            e.updated_at = 1; // older than existing -> skipped
            e.account = "stale@example.com".to_string();
            e
        };

        let brand_new = entry(Uuid::new_v4(), "New", "new@example.com", "SECRETNEW00", 1);

        let (merged, report) = merge_entries(&existing, &[newer_update.clone(), stale_for_keep, brand_new.clone()]);

        assert_eq!(report, MergeReport { added: 1, updated: 1, skipped: 1 });
        assert!(merged.contains(&newer_update));
        assert!(merged.contains(&brand_new));
        assert!(merged.contains(&existing[0]));
        assert_eq!(merged.len(), 3);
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
        let key = crypto::VaultKey::generate();
        let wrapped = crypto::wrap_key_with_passphrase_params(&key, PASSPHRASE, params).unwrap();
        seal_vault_with_slots(Uuid::new_v4(), entries, &key, vec![Slot::from_passphrase(&wrapped)]).unwrap()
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
        seal_vault_with_slots(Uuid::new_v4(), &[], &key, vec![slot]).unwrap()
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
        assert_eq!(open_vault_with_passphrase(&at_the_limit, PASSPHRASE).unwrap(), entries);

        let one_over = padded_to(export, MAX_IMPORT_BYTES + 1);
        assert_eq!(
            open_vault_with_passphrase(&one_over, PASSPHRASE),
            Err(VaultError::Malformed(IMPORT_TOO_LARGE.to_string()))
        );
    }

    #[test]
    fn an_oversized_file_is_refused_before_it_is_parsed() {
        // Not JSON at all. At the limit it gets as far as the parser, which
        // says so; one byte over, it is turned away on its size alone.
        let parsed = open_vault_with_passphrase(&vec![b'x'; MAX_IMPORT_BYTES], PASSPHRASE).unwrap_err();
        assert!(matches!(&parsed, VaultError::Malformed(text) if text.starts_with("not valid vault JSON")), "{parsed}");

        let refused = open_vault_with_passphrase(&vec![b'x'; MAX_IMPORT_BYTES + 1], PASSPHRASE).unwrap_err();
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
                open_vault_with_passphrase(&export, PASSPHRASE).unwrap(),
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
                open_vault_with_passphrase(&export_claiming(m_kib, t, p), PASSPHRASE),
                refused,
                "m_kib={m_kib} t={t} p={p}"
            );
        }

        // The very same crafted file with parameters inside the limits is
        // not refused: the key is derived, and only then does the garbage
        // wrapped key fail — as a wrong passphrase. (Small parameters here;
        // `a_slot_at_the_argon2id_ceiling_opens` covers the ceiling itself.)
        assert_eq!(open_vault_with_passphrase(&export_claiming(8, 1, 1), PASSPHRASE), Err(VaultError::WrongPassphrase));
        assert_eq!(
            open_vault_with_passphrase(&export_claiming(128, 10, 16), PASSPHRASE),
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
                open_vault_with_passphrase(file, PASSPHRASE),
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
            open_vault_with_passphrase(&export_claiming(1 << 40, 3, 4), PASSPHRASE),
            Err(VaultError::NoPassphraseSlot)
        );
    }

    #[test]
    fn an_export_of_exactly_the_entry_limit_opens_and_one_more_is_refused() {
        let at_the_limit = many_entries(MAX_IMPORT_ENTRIES);
        let export = export_with_params(&at_the_limit, FAST);
        assert_eq!(open_vault_with_passphrase(&export, PASSPHRASE).unwrap().len(), MAX_IMPORT_ENTRIES);

        let one_over = many_entries(MAX_IMPORT_ENTRIES + 1);
        let refused = open_vault_with_passphrase(&export_with_params(&one_over, FAST), PASSPHRASE).unwrap_err();
        assert_eq!(refused, VaultError::Malformed(IMPORT_TOO_MANY_ENTRIES.to_string()));
        // The payload was decrypted to be counted; none of it is in the
        // refusal.
        let text = refused.to_string();
        for from_the_file in ["JBSWY3DPEHPK3PXP", "user0@example.com", "5001"] {
            assert!(!text.contains(from_the_file), "{text}");
        }

        // Tombstones are entries too: they are merged like any other.
        let mut with_tombstones = many_entries(MAX_IMPORT_ENTRIES - 1);
        with_tombstones.push(tombstone_of(entry(Uuid::new_v4(), "Gone", "a@example.com", "SECRETAAAA", 1), 2));
        with_tombstones.push(tombstone_of(entry(Uuid::new_v4(), "Gone", "b@example.com", "SECRETBBBB", 1), 2));
        assert_eq!(
            open_vault_with_passphrase(&export_with_params(&with_tombstones, FAST), PASSPHRASE),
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
        let sealed = seal_vault(Uuid::new_v4(), &entries, &key).unwrap();
        assert_eq!(open_vault(&sealed, &key).unwrap().len(), MAX_IMPORT_ENTRIES + 1);

        let larger_than_an_import_may_be = padded_to(sealed, MAX_IMPORT_BYTES + 1);
        assert_eq!(open_vault(&larger_than_an_import_may_be, &key).unwrap(), entries);
    }
}
