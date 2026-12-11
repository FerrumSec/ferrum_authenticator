//! The stateful, per-session handle the Code list / Add-by-QR / Add-by-hand
//! screens persist entries through (point 3 of this crate's S3 brief).
//!
//! [`VaultHandle`] is a UniFFI exported object (`Arc<Self>`, shared across
//! calls): the shell creates one per app session from a file path and a
//! 256-bit vault key it already obtained from its own platform key store
//! (Keychain/Secure Enclave, Android Keystore/StrongBox — `ffi` takes raw
//! bytes and neither knows nor cares how they were produced, per invariant
//! I5 being the shell's job). Every mutation reseals and rewrites the
//! file immediately (`vault::seal_vault`) — S3 does not need to batch
//! writes.
//!
//! This is the first thing in the codebase that calls `vault::open_vault`/
//! `vault::seal_vault` through `ffi`; it does not change the file format
//! (`FORMAT.md` is frozen) or add any new persistence behavior beyond
//! "read it in, write it back out" that `vault`'s own round-trip tests
//! already exercise.
//!
//! "Read it in, write it back out" means *all* of it. The handle keeps the
//! whole `vault::VaultContents` it opened — the live entries, the markers
//! of deleted ones, and everything in the file this version does not
//! understand — and every save writes that back. It never rebuilds the
//! file from the entries alone; that is how fields a later version had
//! stored in a vault used to disappear at the first save (`FORMAT.md` §7).
//!
//! # How a write reaches disk
//!
//! The vault file is the only copy of the user's seeds (there are no OS
//! backups, by design), so a write must never be able to destroy it. Every
//! mutation goes through [`seal_and_write`], which:
//!
//! 1. seals the new vault contents in memory;
//! 2. **reads the sealed bytes back** with the same key
//!    ([`verify_sealed`]) and refuses to continue unless they open with the
//!    expected number of entries, the same tombstones and exactly the same
//!    carried fields — a vault that could not be opened again, or one that
//!    had lost something a later version stored in it, is never written;
//! 3. **replaces the file atomically** ([`write_file_atomically`]): the
//!    bytes go to a temporary file beside the vault, are flushed to stable
//!    storage, and are then renamed over it. A crash, kill, power loss or
//!    full disk at any point leaves either the complete previous file or
//!    the complete new one, never an empty or partial one.
//!
//! If any step fails, nothing on disk has changed and the caller rolls its
//! in-memory state back, so memory is never ahead of the file.
//!
//! # Doc comments on exported items are part of the FFI checksum
//!
//! A doc comment (`///`) on a `#[uniffi::export]` function, method or
//! constructor is folded into that item's UniFFI API checksum (observed
//! with `uniffi` 0.33 on 2026-12-11: rewording four doc comments, and
//! nothing else, changed exactly those four checksums). The generated Swift
//! and Kotlin bindings compare every checksum with the library's when it
//! loads and refuse to start on a mismatch. Editing such a doc comment is
//! therefore an interface change like any other: `core/generate-bindings.sh`
//! has to be run and both bindings recommitted in the same change.
//!
//! Where a fix changed what an exported item does without changing its
//! signature, and the bindings were deliberately not regenerated, the new
//! behaviour is described in an ordinary `//` comment at the top of the
//! function body, and the doc comment was left byte for byte as it was
//! ([`VaultHandle::new`], [`VaultHandle::import_ferrumvault`],
//! [`VaultHandle::import_plain_otpauth_list`], and
//! `crate::validate_manual_entry`). Fold those notes into the doc comments
//! the next time the bindings are regenerated for any reason.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::codegen::{compute_code, FfiCode, FfiOtpError};
use crate::entry::{FfiAlgorithm, FfiEntry, FfiEntryDraft};
use crate::import_export::{
    FfiBadLine, FfiCxfExportResult, FfiGoogleMigrationImportResult, FfiImportWarning, FfiMergeReport,
    FfiPlainListImportResult, FfiThirdPartyImportResult,
};

/// `.ferrumvault` export's passphrase floor (FR-EX-1: "at least 12
/// characters"). Counted in `char`s (not bytes), so multi-byte UTF-8
/// passphrases aren't penalized for their encoded length.
pub const MIN_EXPORT_PASSPHRASE_LEN: usize = 12;

/// Everything that can go wrong opening, mutating, or persisting a vault
/// through a [`VaultHandle`]. Combines `vault::VaultError`'s variants
/// (file-format problems) with the handle's own concerns (file I/O, a
/// malformed vault-key argument, an unknown entry id) — kept as `ffi`'s own
/// type rather than exposing `vault::VaultError` directly across the
/// boundary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiVaultError {
    #[error("I/O error: {0}")]
    Io(String),
    #[error("malformed vault file: {0}")]
    Malformed(String),
    #[error("unsupported vault format: {0}")]
    UnsupportedFormat(String),
    #[error("unsupported vault version: {0} (this build only reads the current version)")]
    UnsupportedVersion(u32),
    #[error("unsupported cipher: {0}")]
    UnsupportedCipher(String),
    #[error("vault file has no passphrase slot")]
    NoPassphraseSlot,
    #[error("vault file failed to authenticate (corrupted, tampered, or wrong key)")]
    Tampered,
    #[error("wrong passphrase, or the export file is corrupted")]
    WrongPassphrase,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("vault key must be exactly 32 bytes, got {0}")]
    InvalidKeyLength(u64),
    #[error("no entry with that id")]
    EntryNotFound,
    #[error("{0}")]
    CodeGeneration(String),
    #[error("next_code is not applicable to an HOTP entry (it would require incrementing and persisting the counter, not just previewing a code)")]
    NotApplicableForHotp,
    #[error("generate_hotp_code is not applicable to a TOTP entry (its code is purely time-derived — there is no counter to advance and persist)")]
    NotApplicableForTotp,
    #[error("passphrase must be at least {min} characters, got {got}")]
    PassphraseTooShort { min: u32, got: u32 },
    #[error("not a valid otpauth-migration:// URI: {0}")]
    MigrationMalformed(String),
    #[error("expected scheme \"otpauth-migration\", got {0:?}")]
    MigrationWrongScheme(String),
    #[error("missing \"data\" query parameter")]
    MigrationMissingData,
    #[error("\"data\" parameter is not valid base64: {0}")]
    MigrationInvalidBase64(String),
    #[error("malformed migration payload: {0}")]
    MigrationInvalidProtobuf(String),
    #[error("not valid CXF JSON: {0}")]
    CxfMalformed(String),
    #[error("not valid Aegis export JSON: {0}")]
    AegisMalformed(String),
    #[error("this Aegis export is encrypted — use Aegis's own export-without-encryption option")]
    AegisEncrypted,
    #[error("not valid 2FAS backup JSON: {0}")]
    TwoFasMalformed(String),
    #[error("this 2FAS backup is encrypted — use 2FAS's own export-without-password option")]
    TwoFasEncrypted,
    #[error("not valid Proton Authenticator export JSON: {0}")]
    ProtonMalformed(String),
    #[error("unsupported Proton Authenticator export version {0} (this build only reads version 1)")]
    ProtonUnsupportedVersion(u64),
    #[error("this Proton Authenticator export is password-protected — use its own export-without-password option")]
    ProtonPasswordProtected,
}

impl From<import::GoogleMigrationError> for FfiVaultError {
    fn from(err: import::GoogleMigrationError) -> Self {
        match err {
            import::GoogleMigrationError::Malformed(s) => FfiVaultError::MigrationMalformed(s),
            import::GoogleMigrationError::WrongScheme(s) => FfiVaultError::MigrationWrongScheme(s),
            import::GoogleMigrationError::MissingData => FfiVaultError::MigrationMissingData,
            import::GoogleMigrationError::InvalidBase64(s) => FfiVaultError::MigrationInvalidBase64(s),
            import::GoogleMigrationError::InvalidProtobuf(s) => FfiVaultError::MigrationInvalidProtobuf(s),
        }
    }
}

impl From<import::CxfError> for FfiVaultError {
    fn from(err: import::CxfError) -> Self {
        match err {
            import::CxfError::Malformed(s) => FfiVaultError::CxfMalformed(s),
        }
    }
}

impl From<import::AegisError> for FfiVaultError {
    fn from(err: import::AegisError) -> Self {
        match err {
            import::AegisError::Malformed(s) => FfiVaultError::AegisMalformed(s),
            import::AegisError::Encrypted => FfiVaultError::AegisEncrypted,
        }
    }
}

impl From<import::TwoFasError> for FfiVaultError {
    fn from(err: import::TwoFasError) -> Self {
        match err {
            import::TwoFasError::Malformed(s) => FfiVaultError::TwoFasMalformed(s),
            import::TwoFasError::Encrypted => FfiVaultError::TwoFasEncrypted,
        }
    }
}

impl From<import::ProtonError> for FfiVaultError {
    fn from(err: import::ProtonError) -> Self {
        match err {
            import::ProtonError::Malformed(s) => FfiVaultError::ProtonMalformed(s),
            import::ProtonError::UnsupportedVersion(v) => FfiVaultError::ProtonUnsupportedVersion(v),
            import::ProtonError::PasswordProtected => FfiVaultError::ProtonPasswordProtected,
        }
    }
}

/// A plain `otpauth://` list (and Ente's export, which is one) has no
/// format-specific error of its own: the only way a whole list is refused
/// is that it is over one of the limits every import is held to
/// (`import::ImportLimit`). That is reported as [`FfiVaultError::Malformed`]
/// carrying the limit's fixed text — an existing variant, so the generated
/// Swift and Kotlin bindings are unchanged. Every other importer reports
/// the same limits through its own `…Malformed` variant, and a
/// `.ferrumvault` file through `Malformed`/`Kdf` (see
/// `vault::open_vault_with_passphrase`).
impl From<import::ImportLimit> for FfiVaultError {
    fn from(limit: import::ImportLimit) -> Self {
        FfiVaultError::Malformed(limit.to_string())
    }
}

impl From<vault::VaultError> for FfiVaultError {
    fn from(err: vault::VaultError) -> Self {
        match err {
            vault::VaultError::Malformed(s) => FfiVaultError::Malformed(s),
            vault::VaultError::UnsupportedFormat(s) => FfiVaultError::UnsupportedFormat(s),
            vault::VaultError::UnsupportedVersion(v) => FfiVaultError::UnsupportedVersion(v),
            vault::VaultError::UnsupportedCipher(s) => FfiVaultError::UnsupportedCipher(s),
            vault::VaultError::NoPassphraseSlot => FfiVaultError::NoPassphraseSlot,
            vault::VaultError::Tampered => FfiVaultError::Tampered,
            vault::VaultError::WrongPassphrase => FfiVaultError::WrongPassphrase,
            vault::VaultError::Kdf(s) => FfiVaultError::Kdf(s),
        }
    }
}

impl From<FfiOtpError> for FfiVaultError {
    fn from(err: FfiOtpError) -> Self {
        FfiVaultError::CodeGeneration(err.to_string())
    }
}

/// `crypto::VaultKey` is `ZeroizeOnDrop`, and the rest of this state is
/// exactly what `vault::seal_vault`/`vault::open_vault` already need —
/// nothing here is a new place for a secret to sit around unwiped beyond
/// what those two crates already guard (see this module's doc comment).
///
/// `contents` is everything the vault file held when it was opened, as
/// changed since: the live entries, the markers of deleted ones, and —
/// untouched from open to save — whatever a later version left in the file
/// that this one does not understand (`vault::Carried`). Every save writes
/// all of it back; nothing is re-created from the entries alone.
struct VaultState {
    path: PathBuf,
    vault_key: crypto::VaultKey,
    contents: vault::VaultContents,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Appended to the vault file's own name to form the temporary file a write
/// goes to first (`vault.ferrumvault` -> `vault.ferrumvault.tmp`), in the
/// same directory — so the rename that publishes it never crosses a file
/// system, and the file inherits whatever the shell applied to that
/// directory (iOS's backup exclusion is set on the directory; Android's
/// file sits in the app's private, never-backed-up `files/`).
const TEMP_FILE_SUFFIX: &str = ".tmp";

/// What [`verify_sealed`] reports when freshly sealed bytes do not read
/// back. A fixed text on purpose: the underlying parse error can quote
/// field names and values from the decrypted payload, which must never
/// reach an error string (I2).
const SEAL_VERIFICATION_FAILED: &str =
    "the newly sealed vault did not read back correctly; nothing was written and the existing vault file is unchanged";

/// Serializes every vault-file replacement in this process. Each
/// [`VaultHandle`] already serializes its own writes through its mutex;
/// this covers two handles opened on the same path, which would otherwise
/// share one temporary file name and could rename a half-written file into
/// place — the very failure [`write_file_atomically`] exists to rule out.
/// Held only for the duration of one small file write.
static FILE_REPLACE_LOCK: Mutex<()> = Mutex::new(());

fn temp_path_for(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(TEMP_FILE_SUFFIX);
    PathBuf::from(name)
}

/// Read-back check on freshly sealed bytes, before they are allowed
/// anywhere near the disk: they must open with the key they were sealed
/// under and hold what `expected` holds — as many live entries, the same
/// tombstones, and exactly the same carried fields (the unknown top-level
/// fields, the slots, the unknown payload-level fields). A save that would
/// have dropped or altered something a later version stored in the vault
/// is refused here rather than written.
///
/// `vault::seal_vault` is not supposed to be able to produce anything else
/// — this is the last line of defence against the class of bug where it
/// does (an entry that serializes into a payload that cannot be parsed
/// again), because writing such a file is unrecoverable: the next launch
/// cannot open the vault and there is no other copy. The cost is one AEAD
/// open and one JSON parse of a small payload; no key derivation.
fn verify_sealed(
    sealed: &[u8],
    vault_key: &crypto::VaultKey,
    expected: &vault::VaultContents,
) -> Result<(), FfiVaultError> {
    match vault::open_vault(sealed, vault_key) {
        Ok(reopened)
            if reopened.vault_id == expected.vault_id
                && reopened.entries.len() == expected.entries.len()
                && reopened.tombstones == expected.tombstones
                && reopened.carried == expected.carried =>
        {
            Ok(())
        }
        // A failed open or a difference. The cause is deliberately
        // dropped, not forwarded — see `SEAL_VERIFICATION_FAILED`.
        _ => Err(FfiVaultError::Malformed(SEAL_VERIFICATION_FAILED.to_string())),
    }
}

/// Creates (or truncates a stale) `path`, writes `bytes`, and flushes them
/// and the file's metadata to stable storage before returning.
fn write_and_sync(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Best effort: asks the OS to make the rename itself durable by flushing
/// the directory that holds `path`. A failure here is ignored — the new
/// file is already complete and in place; the worst case is that a power
/// loss in the next instant brings back the (equally complete) previous
/// file. Not every platform lets a directory be opened and synced.
fn sync_parent_dir(path: &Path) {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
}

/// Replaces the file at `path` with `bytes` such that a reader — including
/// this app after a crash, a kill, a power loss or a full disk at any
/// moment — sees either the complete previous contents or the complete new
/// ones, never an empty or partial file.
///
/// The bytes are written to [`temp_path_for`]`(path)` in the same
/// directory and synced; only then is that file renamed over `path` (an
/// atomic replacement on every file system the app runs on), and the
/// directory is synced on a best-effort basis. On any failure the
/// temporary file is removed and `path` has not been touched.
///
/// The error carries only the OS's own description of the failure (never
/// a path or any file contents).
fn write_file_atomically(path: &Path, bytes: &[u8]) -> Result<(), FfiVaultError> {
    let _guard = FILE_REPLACE_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let temp_path = temp_path_for(path);
    let replaced = write_and_sync(&temp_path, bytes).and_then(|()| std::fs::rename(&temp_path, path));
    if let Err(e) = replaced {
        // Best effort: there may be nothing to remove (the create itself
        // failed), and nothing more useful to do if the removal fails.
        let _ = std::fs::remove_file(&temp_path);
        return Err(FfiVaultError::Io(e.to_string()));
    }

    sync_parent_dir(path);
    Ok(())
}

/// The second half of every write: `sealed` replaces the file at `path`
/// only if it first reads back under `vault_key` as `expected`
/// ([`verify_sealed`]). Verification comes strictly before the first byte
/// is written, so a failed check leaves the disk exactly as it was.
fn verify_then_replace(
    path: &Path,
    sealed: &[u8],
    vault_key: &crypto::VaultKey,
    expected: &vault::VaultContents,
) -> Result<(), FfiVaultError> {
    verify_sealed(sealed, vault_key, expected)?;
    write_file_atomically(path, sealed)
}

/// Seals `contents` under `state`'s vault key, checks that the sealed
/// bytes read back ([`verify_sealed`]), and only then replaces the file at
/// `state`'s path with them, atomically ([`write_file_atomically`]). On any
/// error nothing on disk has changed.
///
/// Shared by [`persist`] (which reseals whatever is currently in
/// `state.contents`) and every import method below (which seal a
/// freshly-merged vault *before* committing it to `state.contents`, so a
/// failed write never leaves the in-memory vault ahead of what's on disk,
/// and a merge is never partially applied).
fn seal_and_write(state: &VaultState, contents: &vault::VaultContents) -> Result<(), FfiVaultError> {
    let sealed = vault::seal_vault(contents, &state.vault_key)?;
    verify_then_replace(&state.path, &sealed, &state.vault_key, contents)
}

fn persist(state: &VaultState) -> Result<(), FfiVaultError> {
    seal_and_write(state, &state.contents)
}

/// Builds the `uri::EntryDraft` a live `vault::Entry` serializes to for an
/// `otpauth://` URI — shared by [`VaultHandle::export_otpauth_list`] (every
/// live entry) and [`VaultHandle::entry_otpauth_uri`] (exactly one), so the
/// `vault::Entry` -> `uri::EntryDraft` field mapping (`FORMAT.md` §8) is
/// written once, not twice.
fn entry_to_uri_draft(e: &vault::Entry) -> uri::EntryDraft {
    uri::EntryDraft {
        otp_type: match e.entry_type {
            vault::EntryType::Totp => uri::OtpType::Totp,
            vault::EntryType::Hotp => uri::OtpType::Hotp,
        },
        issuer: e.issuer.clone(),
        account: e.account.clone(),
        secret: uri::decode_base32_secret(&e.secret).unwrap_or_default(),
        algorithm: match e.algorithm {
            vault::Algorithm::Sha1 => uri::OtpAlgorithm::Sha1,
            vault::Algorithm::Sha256 => uri::OtpAlgorithm::Sha256,
            vault::Algorithm::Sha512 => uri::OtpAlgorithm::Sha512,
        },
        digits: e.digits,
        period_secs: e.period,
        counter: e.counter,
        extra_params: Vec::new(),
    }
}

/// Merges `incoming` — an import's live entries — into `state.contents`,
/// persists the merged vault, and only then commits it to `state.contents`
/// — so a write failure (disk full, permissions) never leaves memory ahead
/// of disk, matching [`persist`]'s own failure handling in
/// [`VaultHandle::add_entry`].
///
/// Entries are all an import ever brings in (`FORMAT.md` §6 and §10): an
/// imported file's tombstones delete nothing here and are not kept, and
/// its unknown fields above the entries are not this vault's to adopt. An
/// entry that was deleted here and is in the imported file comes back.
fn merge_and_persist(
    state: &mut std::sync::MutexGuard<'_, VaultState>,
    incoming: &[vault::Entry],
) -> Result<vault::MergeReport, FfiVaultError> {
    let (merged, report) = vault::merge_entries(&state.contents, incoming, now_unix());
    seal_and_write(state, &merged)?;
    state.contents = merged;
    Ok(report)
}

/// A UniFFI object: the shell holds one `Arc<VaultHandle>` per unlocked
/// session. Interior mutability (`Mutex`) is needed because UniFFI calls
/// exported object methods on a shared reference.
#[derive(uniffi::Object)]
pub struct VaultHandle {
    inner: Mutex<VaultState>,
}

impl VaultHandle {
    fn lock(&self) -> std::sync::MutexGuard<'_, VaultState> {
        // Recover from a poisoned mutex rather than panicking across the
        // FFI boundary a second time over: a panic inside one call must
        // not permanently brick every later call to the same handle.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[uniffi::export]
impl VaultHandle {
    /// Opens the vault file at `path` using `vault_key` (exactly 32 raw
    /// bytes), or — if no file exists there yet — starts a fresh, empty
    /// in-memory vault with a freshly generated `vault_id` (first run).
    /// Nothing is written to disk until the first [`Self::add_entry`].
    #[uniffi::constructor]
    pub fn new(path: String, vault_key: Vec<u8>) -> Result<std::sync::Arc<Self>, FfiVaultError> {
        // (The doc comment above is unchanged on purpose — see "Doc
        // comments on exported items are part of the FFI checksum" at the
        // top of this module.)
        //
        // "No file exists there yet" means exactly that: reading the path
        // failed with "not found". Any other failure to read it — the
        // directory cannot be searched, the path runs through something
        // that is not a directory, an I/O error — is `FfiVaultError::Io`,
        // and no handle is returned. It must never be taken for a first
        // run: a handle that believed the vault was empty would, on its
        // first save, replace the real file with that empty vault
        // (atomically, and verified), and there is no other copy.
        let key_len = vault_key.len() as u64;
        let key_bytes: [u8; crypto::KEY_LEN] = vault_key
            .try_into()
            .map_err(|_| FfiVaultError::InvalidKeyLength(key_len))?;
        let vault_key = crypto::VaultKey::from_bytes(key_bytes);
        let path_buf = PathBuf::from(&path);

        // Read first and classify the failure, rather than asking whether
        // the file exists: `Path::exists()` answers "no" for *every* error,
        // not only for a missing file.
        // Everything the file holds is kept from here until it is saved
        // again — not only the entries. That includes what this version
        // does not understand (`vault::Carried`): a later version's
        // top-level fields, slots and payload-level fields are written back
        // by every save exactly as they were read.
        let mut contents = match std::fs::read(&path_buf) {
            Ok(bytes) => vault::open_vault(&bytes, &vault_key)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vault::VaultContents::new(Uuid::new_v4()),
            // The OS's own description of the failure only — never the
            // path, and there are no contents to quote.
            Err(e) => return Err(FfiVaultError::Io(e.to_string())),
        };

        // A deleted entry's marker is kept for 90 days (`FORMAT.md` §3a).
        // The older ones are dropped here, each time the vault is opened;
        // they are gone from the file at the next save. Nothing is written
        // just for this.
        contents.purge_expired_tombstones(now_unix());

        Ok(std::sync::Arc::new(Self {
            inner: Mutex::new(VaultState { path: path_buf, vault_key, contents }),
        }))
    }

    /// Assigns `id`/`created_at`/`updated_at`, appends `draft` as a new
    /// entry, reseals, and rewrites the file (FR-AC-5: nothing is written
    /// until this is called, i.e. until the user confirms).
    pub fn add_entry(&self, draft: FfiEntryDraft) -> Result<FfiEntry, FfiVaultError> {
        let mut state = self.lock();
        let now = now_unix();
        let entry = vault::Entry {
            id: Uuid::new_v4(),
            entry_type: draft.otp_type.into(),
            issuer: draft.issuer,
            account: draft.account,
            secret: draft.secret_base32,
            algorithm: draft.algorithm.into(),
            digits: draft.digits,
            period: draft.period_secs,
            counter: draft.counter,
            note: None,
            favorite: false,
            sort: 0,
            created_at: now,
            updated_at: now,
            ext: Default::default(),
        };

        state.contents.entries.push(entry.clone());
        if let Err(e) = persist(&state) {
            // Don't leave the in-memory list ahead of what's on disk.
            state.contents.entries.pop();
            return Err(e);
        }
        Ok(FfiEntry::from(&entry))
    }

    /// Every live (non-tombstoned) entry, for the Code list screen
    /// (FR-CD-1), ordered for direct display: **favorites first**, then
    /// ascending by [`FfiEntry::sort`] within each of those two groups, with
    /// ties (equal `sort`, e.g. the default `0` before anything has been
    /// explicitly reordered) broken by ascending `created_at` so the order
    /// is still stable and predictable. This ordering is this method's job,
    /// not the shell's — a shell should render what this returns as-is
    /// rather than re-sorting it, so both platforms show the same order for
    /// the same vault. [`Self::set_favorite`] and [`Self::reorder`] are how
    /// a shell changes what this produces.
    pub fn list_entries(&self) -> Vec<FfiEntry> {
        let state = self.lock();
        let mut entries: Vec<&vault::Entry> = state
            .contents
            .entries
            .iter()
            .collect();
        entries.sort_by(|a, b| {
            // `bool`'s `Ord` puts `false` before `true`; a favorite (`true`)
            // must sort first, so compare `b` against `a` to invert it.
            b.favorite
                .cmp(&a.favorite)
                .then(a.sort.cmp(&b.sort))
                .then(a.created_at.cmp(&b.created_at))
        });
        entries.into_iter().map(FfiEntry::from).collect()
    }

    /// Updates `issuer`/`account`/`note` on an existing entry and bumps
    /// `updated_at` (FR-OR-3). Every other field — `secret`, `algorithm`,
    /// `digits`, `period`/`counter`, `favorite`, `sort`, and `id` itself —
    /// is untouched, and this method's own signature makes that a
    /// structural guarantee rather than a convention: there is simply no
    /// parameter here a caller could use to pass a new secret or algorithm
    /// through. Changing the secret an entry was created with is not a
    /// supported operation at all (`FORMAT.md`: "never editable after
    /// creation").
    pub fn update_entry(
        &self,
        id: String,
        issuer: Option<String>,
        account: String,
        note: Option<String>,
    ) -> Result<FfiEntry, FfiVaultError> {
        let mut state = self.lock();
        let uuid = Uuid::parse_str(&id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let idx = state
            .contents
            .entries
            .iter()
            .position(|e| e.id == uuid)
            .ok_or(FfiVaultError::EntryNotFound)?;

        let previous = state.contents.entries[idx].clone();
        state.contents.entries[idx].issuer = issuer;
        state.contents.entries[idx].account = account;
        state.contents.entries[idx].note = note;
        state.contents.entries[idx].updated_at = now_unix();

        if let Err(e) = persist(&state) {
            // Don't leave the in-memory entry ahead of what's on disk.
            state.contents.entries[idx] = previous;
            return Err(e);
        }
        Ok(FfiEntry::from(&state.contents.entries[idx]))
    }

    /// Toggles `favorite` on an existing entry and bumps `updated_at`
    /// (FR-OR-2). See [`Self::list_entries`] for how `favorite` affects
    /// display order.
    pub fn set_favorite(&self, id: String, favorite: bool) -> Result<FfiEntry, FfiVaultError> {
        let mut state = self.lock();
        let uuid = Uuid::parse_str(&id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let idx = state
            .contents
            .entries
            .iter()
            .position(|e| e.id == uuid)
            .ok_or(FfiVaultError::EntryNotFound)?;

        let previous = state.contents.entries[idx].clone();
        state.contents.entries[idx].favorite = favorite;
        state.contents.entries[idx].updated_at = now_unix();

        if let Err(e) = persist(&state) {
            state.contents.entries[idx] = previous;
            return Err(e);
        }
        Ok(FfiEntry::from(&state.contents.entries[idx]))
    }

    /// Persists a new display order for the live entries named in
    /// `ordered_ids` (FR-OR-2): the entry with id `ordered_ids[0]` gets
    /// `sort = 0`, `ordered_ids[1]` gets `sort = 1`, and so on, bumping each
    /// one's `updated_at`. A live entry **not** named in `ordered_ids` keeps
    /// its existing `sort` untouched — a shell reordering only the
    /// favorites section, say, doesn't have to also re-send every other
    /// entry's id just to leave it alone.
    ///
    /// Rejects the whole call with [`FfiVaultError::EntryNotFound`], without
    /// writing anything, if `ordered_ids` contains an id that isn't a
    /// malformed UUID or doesn't name a live entry — the same fail-closed,
    /// validate-before-mutate discipline every other mutating method here
    /// follows.
    pub fn reorder(&self, ordered_ids: Vec<String>) -> Result<(), FfiVaultError> {
        let mut state = self.lock();

        let mut uuids = Vec::with_capacity(ordered_ids.len());
        for id in &ordered_ids {
            let uuid = Uuid::parse_str(id).map_err(|_| FfiVaultError::EntryNotFound)?;
            if !state.contents.entries.iter().any(|e| e.id == uuid) {
                return Err(FfiVaultError::EntryNotFound);
            }
            uuids.push(uuid);
        }

        let previous = state.contents.entries.clone();
        let now = now_unix();
        for (index, uuid) in uuids.iter().enumerate() {
            if let Some(e) = state.contents.entries.iter_mut().find(|e| e.id == *uuid) {
                e.sort = index as i64;
                e.updated_at = now;
            }
        }

        if let Err(e) = persist(&state) {
            state.contents.entries = previous;
            return Err(e);
        }
        Ok(())
    }

    /// Tombstones an entry (FR-OR-4): sets `deleted_at` rather than
    /// physically removing the record, matching `FORMAT.md`'s
    /// tombstone-based deletion/merge semantics (kept so a future sync
    /// phase, or a `.ferrumvault` re-import, can reconcile the delete
    /// instead of silently resurrecting the entry). After this call
    /// succeeds, [`Self::list_entries`] never returns this entry again,
    /// although the tombstone itself survives a reopen-from-disk and an
    /// export/import round trip, exactly like any other entry field.
    pub fn delete_entry(&self, id: String) -> Result<(), FfiVaultError> {
        // (The doc comment above is unchanged on purpose — see "Doc
        // comments on exported items are part of the FFI checksum" at the
        // top of this module. It describes how deleting worked until
        // 2026-12-11; this is how it works now.)
        //
        // The entry is *removed*, and what takes its place is a
        // `vault::Tombstone`: its id and the time, nothing else
        // (`FORMAT.md` §3a). The secret, issuer, account, note, parameters
        // and any unknown fields the entry carried are not kept anywhere —
        // not in this handle's state and not in the file the save below
        // writes. (As everywhere in this crate, the freed strings are not
        // overwritten in memory, and the file system is not asked to scrub
        // the old file's blocks.)
        //
        // The marker stays in the on-device file for 90 days (see `new`).
        // It is not written into an export, and importing a backup that
        // still has the entry brings the entry back
        // (`vault::merge_entries`).
        let mut state = self.lock();
        let uuid = Uuid::parse_str(&id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let idx = state
            .contents
            .entries
            .iter()
            .position(|e| e.id == uuid)
            .ok_or(FfiVaultError::EntryNotFound)?;

        let removed = state.contents.entries.remove(idx);
        state.contents.tombstones.push(vault::Tombstone { id: uuid, deleted_at: now_unix() });

        if let Err(e) = persist(&state) {
            // Nothing was written: the entry is still in the file, so it
            // goes back where it was here too.
            state.contents.tombstones.pop();
            state.contents.entries.insert(idx, removed);
            return Err(e);
        }
        Ok(())
    }

    /// Returns the one `otpauth://` URI for a single live entry (FR-OR-5,
    /// "show as QR"). **This is the fourth and only other sanctioned path a
    /// raw seed is allowed to cross the shell/core boundary on, alongside
    /// add, import, and export (invariant I2)** — it exists solely for an
    /// explicit, user-initiated "show this account as a QR code" action,
    /// never for anything a shell would call incidentally (there is no
    /// listing call, no code-generation call, nothing else in this crate
    /// that reaches for an entry's secret this way).
    ///
    /// Matching every other sensitive export in this crate
    /// (`export_to_passphrase`, `export_otpauth_list`, `export_cxf`), this
    /// method itself does not check who is calling it or require
    /// re-authentication first — FR-OR-5's "re-authenticated" requirement
    /// is enforced by the shell, before it calls this, not by this crate.
    pub fn entry_otpauth_uri(&self, id: String) -> Result<String, FfiVaultError> {
        let state = self.lock();
        let uuid = Uuid::parse_str(&id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let entry = state
            .contents
            .entries
            .iter()
            .find(|e| e.id == uuid)
            .ok_or(FfiVaultError::EntryNotFound)?;
        Ok(uri::to_otpauth_uri(&entry_to_uri_draft(entry)))
    }

    /// Checks whether `draft` — a not-yet-saved entry fresh out of
    /// [`crate::parse_otpauth`] or [`crate::validate_manual_entry`] — is the
    /// same account as one already in this vault (FR-AC-6), per
    /// `FORMAT.md` merge rule 2 (same `secret` + `issuer` + `account`).
    ///
    /// The comparison happens entirely inside Rust (`vault::find_duplicate`,
    /// the exact comparator `vault::merge_entries` already uses for bulk
    /// import, not a second one written here); only a match/no-match and
    /// the matched *existing* entry's non-secret fields — [`FfiEntry`] has
    /// no `secret` field at all — ever cross back out. The shell never sees
    /// any existing entry's secret through this call, even on a match.
    pub fn find_duplicate(&self, draft: FfiEntryDraft) -> Option<FfiEntry> {
        let state = self.lock();
        vault::find_duplicate(&state.contents.entries, &draft.secret_base32, draft.issuer.as_deref(), &draft.account)
            .map(FfiEntry::from)
    }

    /// Generates the current code for the entry with id `entry_id`, using
    /// the system time (`ffi`'s job to read, per `otp`'s "never read the
    /// clock" design — see `codegen` module docs).
    pub fn current_code(&self, entry_id: String) -> Result<FfiCode, FfiVaultError> {
        let state = self.lock();
        let id = Uuid::parse_str(&entry_id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let entry = state
            .contents
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or(FfiVaultError::EntryNotFound)?;

        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let code = compute_code(
            entry.entry_type.into(),
            &entry.secret,
            entry.algorithm.into(),
            entry.digits,
            entry.period,
            entry.counter,
            unix_time,
        )?;
        Ok(code)
    }

    /// Generates the code for the TOTP period immediately *after* the
    /// current one (FR-CD-4: "show the next code, labelled, during the
    /// last five seconds of a TOTP period"), using the system time plus
    /// one period.
    ///
    /// TOTP-only: an HOTP code has no "next" value without incrementing
    /// (and persisting) its counter, which is a different, mutating
    /// action this read-only preview must not perform — calling this on
    /// an HOTP entry returns [`FfiVaultError::NotApplicableForHotp`]
    /// rather than silently returning a counter-advanced code the shell
    /// never asked to commit.
    pub fn next_code(&self, entry_id: String) -> Result<FfiCode, FfiVaultError> {
        let state = self.lock();
        let id = Uuid::parse_str(&entry_id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let entry = state
            .contents
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or(FfiVaultError::EntryNotFound)?;

        if entry.entry_type != vault::EntryType::Totp {
            return Err(FfiVaultError::NotApplicableForHotp);
        }

        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let period = entry.period.unwrap_or(uri::DEFAULT_PERIOD_SECS);

        let code = compute_code(
            entry.entry_type.into(),
            &entry.secret,
            entry.algorithm.into(),
            entry.digits,
            entry.period,
            entry.counter,
            unix_time + period,
        )?;
        Ok(code)
    }

    /// Generates the *next* HOTP code for the entry with id `entry_id` and
    /// **persists the advanced counter before returning** (FR-AC-4: "the
    /// counter survives an app kill straight after a code is shown" — by
    /// the time the returned code is on screen, the new counter must
    /// already be on disk, not just sitting in memory).
    ///
    /// This is the mutating counterpart to [`Self::current_code`] (which
    /// only *reads* `entry.counter` and never advances it) and to
    /// [`Self::next_code`] (which previews the *next* value for a TOTP
    /// entry without persisting anything) — calling this is how a shell
    /// says "show the next HOTP code and remember that it was shown".
    ///
    /// TOTP-only entries have no counter to advance: calling this on one
    /// returns [`FfiVaultError::NotApplicableForTotp`] rather than
    /// silently reusing the time-derived code, since a TOTP code is purely
    /// time-derived and has no "generate and advance" concept the way
    /// HOTP does.
    ///
    /// Follows the same lock-mutate-persist-rollback-on-failure pattern as
    /// [`Self::update_entry`]/[`Self::set_favorite`]: if persisting fails,
    /// the in-memory counter is rolled back to its previous value so it is
    /// never left ahead of what's actually on disk.
    pub fn generate_hotp_code(&self, entry_id: String) -> Result<FfiCode, FfiVaultError> {
        let mut state = self.lock();
        let id = Uuid::parse_str(&entry_id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let idx = state
            .contents
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or(FfiVaultError::EntryNotFound)?;

        if state.contents.entries[idx].entry_type != vault::EntryType::Hotp {
            return Err(FfiVaultError::NotApplicableForTotp);
        }

        let previous = state.contents.entries[idx].clone();
        let secret_bytes = uri::decode_base32_secret(&state.contents.entries[idx].secret)
            .map_err(FfiOtpError::from)?;
        let counter = state.contents.entries[idx].counter.unwrap_or(0);
        let algo: otp::Algorithm = FfiAlgorithm::from(state.contents.entries[idx].algorithm).into();
        let result = otp::next_hotp(&secret_bytes, counter, state.contents.entries[idx].digits, algo)
            .map_err(FfiOtpError::from)?;

        state.contents.entries[idx].counter = Some(result.next_counter);
        state.contents.entries[idx].updated_at = now_unix();

        if let Err(e) = persist(&state) {
            // Don't leave the in-memory counter ahead of what's on disk.
            state.contents.entries[idx] = previous;
            return Err(e);
        }

        Ok(FfiCode {
            code: result.code,
            valid_until: u64::MAX,
        })
    }

    // ---- Export / import (FR-EX-1, FR-EX-2, FR-IM-1, FR-IM-2, FR-IM-3) --

    /// Exports this handle's *current in-memory* entries as an encrypted
    /// `.ferrumvault` file, wrapped under `passphrase` (FR-EX-1) — not a
    /// re-read of the on-device file, so an export always reflects
    /// whatever is currently loaded/mutated in this session.
    ///
    /// Rejects a passphrase shorter than [`MIN_EXPORT_PASSPHRASE_LEN`]
    /// characters with [`FfiVaultError::PassphraseTooShort`] (a specific
    /// reason, not a generic one) before doing any key derivation. The
    /// shell is expected to have already shown [`crate::passphrase_strength`]
    /// and asked the user to enter the passphrase twice — neither of those
    /// is this method's job.
    pub fn export_to_passphrase(&self, passphrase: String) -> Result<Vec<u8>, FfiVaultError> {
        // (The doc comment above is unchanged on purpose — see "Doc
        // comments on exported items are part of the FFI checksum" at the
        // top of this module.)
        //
        // What is counted is what is derived from: the passphrase in
        // Unicode NFC (`crypto::normalize_passphrase`, `FORMAT.md` §4a), in
        // code points. So the same visible passphrase passes or fails this
        // check — and reports the same `got` — however its accented
        // characters reached the app, and `passphrase_strength` agrees
        // with it.
        let got = crypto::normalize_passphrase(&passphrase).chars().count();
        if got < MIN_EXPORT_PASSPHRASE_LEN {
            return Err(FfiVaultError::PassphraseTooShort {
                min: MIN_EXPORT_PASSPHRASE_LEN as u32,
                got: got as u32,
            });
        }
        // Take a snapshot of what is being exported and let go of the lock
        // *before* the slow part: sealing an export runs Argon2id (64 MiB,
        // several hundred milliseconds or more), and holding the handle's
        // mutex across it would stall every `current_code` call — the whole
        // code list — for that long.
        let contents = {
            let state = self.lock();
            state.contents.clone()
        };

        // Note what is *not* read from the state above: the vault key. An
        // export is sealed under a fresh random key that
        // `vault::seal_vault_for_export` generates for this one file and
        // wipes afterwards; the export's passphrase slot wraps that key.
        // The device's hardware-protected vault key never leaves
        // `VaultState` — it is not written into an export in any form, so
        // no export passphrase, however weak, can ever expose it, and no
        // two exports share a key (`FORMAT.md` §5 and §10, 2026-12-11).
        //
        // Of the snapshot, an export takes the live entries and the
        // payload-level fields this version does not understand. It leaves
        // out the tombstones, the device file's slots and its unknown
        // top-level fields, and it refuses — with `Malformed` and a fixed
        // text — to write a file this version's own import would refuse
        // (more than 5,000 accounts, or more than 8 MiB): see
        // `vault::seal_vault_for_export`.
        let bytes = vault::seal_vault_for_export(&contents, &passphrase)?;
        Ok(bytes)
    }

    /// Imports a `.ferrumvault` export file (FR-IM-1): opens `bytes` with
    /// `passphrase`, then merges the result into this handle's existing
    /// entries (`vault::merge_entries`, matched by `id` — these entries
    /// came from another Ferrum vault, so their ids are meaningful and are
    /// *not* replaced, unlike the third-party importers below).
    ///
    /// A wrong passphrase (or a corrupted file) fails via
    /// [`vault::open_vault_with_passphrase`]'s own error *before* this
    /// method touches `self`'s state at all — nothing already in the
    /// vault is ever mutated by a failed import.
    pub fn import_ferrumvault(&self, bytes: Vec<u8>, passphrase: String) -> Result<FfiMergeReport, FfiVaultError> {
        // (The doc comment above is unchanged on purpose — see "Doc
        // comments on exported items are part of the FFI checksum" at the
        // top of this module.)
        //
        // A file over the limits every import is held to (decided
        // 2026-12-11; `FORMAT.md` §10) fails the same way, before `self` is
        // touched: more than 8 MiB or more than 5,000 entries is
        // `FfiVaultError::Malformed`, and a passphrase slot asking for
        // Argon2id parameters above 256 MiB, 10 passes or 16 lanes is
        // `FfiVaultError::Kdf` — refused before any key is derived. Each
        // carries a fixed text. The other `import_*` methods below apply
        // the same size and count limits to their own formats, reported
        // through each format's own `…Malformed` variant.
        //
        // Of the opened file only the live entries are merged in. An entry
        // that was deleted here and is in the file is restored; nothing
        // here is ever deleted by an import (`merge_and_persist`).
        let incoming = vault::open_vault_with_passphrase(&bytes, &passphrase)?;
        let mut state = self.lock();
        let report = merge_and_persist(&mut state, &incoming.entries)?;
        Ok(report.into())
    }

    /// Imports one scanned Google Authenticator migration QR code
    /// (FR-IM-2) — one `otpauth-migration://offline?data=...` URI is one
    /// complete, independently-decodable batch; call this once per
    /// scanned code and use the returned `batch_index`/`batch_size` (when
    /// present) to show "n of m" progress across several scans.
    pub fn import_google_migration(
        &self,
        migration_uri: String,
    ) -> Result<FfiGoogleMigrationImportResult, FfiVaultError> {
        let now = now_unix();
        let batch = import::parse_migration_uri(&migration_uri, now)?;
        let mut state = self.lock();
        let report = merge_and_persist(&mut state, &batch.entries)?;
        Ok(FfiGoogleMigrationImportResult {
            report: report.into(),
            total: batch.total as u32,
            unsupported: batch.unsupported as u32,
            batch_size: batch.batch_size,
            batch_index: batch.batch_index,
        })
    }

    /// Imports a plain `otpauth://` list, one URI per line (FR-IM-3). Bad
    /// lines never fail the whole batch — every good line is still
    /// parsed, merged, and persisted; bad lines come back separately with
    /// their line number and the specific parse failure.
    pub fn import_plain_otpauth_list(&self, text: String) -> Result<FfiPlainListImportResult, FfiVaultError> {
        // (The doc comment above is unchanged on purpose — see "Doc
        // comments on exported items are part of the FFI checksum" at the
        // top of this module.)
        //
        // The one way the whole list is refused is the import limits: more
        // than 8 MiB of text, more than 5,000 accounts, or more than 5,000
        // bad lines is `FfiVaultError::Malformed` with a fixed text, and
        // nothing is merged.
        let now = now_unix();
        let batch = import::parse_plain_otpauth_list(&text, now)?;
        let mut state = self.lock();
        let report = merge_and_persist(&mut state, &batch.entries)?;
        Ok(FfiPlainListImportResult {
            report: report.into(),
            bad_lines: batch.bad_lines.into_iter().map(FfiBadLine::from).collect(),
        })
    }

    // ---- S6: CXF/Aegis/2FAS/Ente/Proton import, plaintext export --------

    /// Imports a CXF 1.0 JSON export (FR-IM-4). CXF has no HOTP credential
    /// type — any HOTP-shaped credential is skipped and counted (via
    /// `skipped`), never silently dropped, same as every unsupported
    /// credential type/algorithm/out-of-range field in this format.
    pub fn import_cxf(&self, text: String) -> Result<FfiThirdPartyImportResult, FfiVaultError> {
        let now = now_unix();
        let batch = import::parse_cxf(&text, now)?;
        let mut state = self.lock();
        let report = merge_and_persist(&mut state, &batch.entries)?;
        Ok(FfiThirdPartyImportResult {
            report: report.into(),
            total: batch.total as u32,
            skipped: batch.skipped.into_iter().map(FfiImportWarning::from).collect(),
        })
    }

    /// Imports an Aegis plaintext JSON export (FR-IM-5). An *encrypted*
    /// Aegis export fails with [`FfiVaultError::AegisEncrypted`] — this
    /// build deliberately does not implement Aegis's own scrypt+AES-GCM-256
    /// scheme (invariant I4: no second, hastily-added crypto primitive);
    /// the user is expected to re-export from Aegis without encryption.
    pub fn import_aegis(&self, text: String) -> Result<FfiThirdPartyImportResult, FfiVaultError> {
        let now = now_unix();
        let batch = import::parse_aegis_export(&text, now)?;
        let mut state = self.lock();
        let report = merge_and_persist(&mut state, &batch.entries)?;
        Ok(FfiThirdPartyImportResult {
            report: report.into(),
            total: batch.total as u32,
            skipped: batch.skipped.into_iter().map(FfiImportWarning::from).collect(),
        })
    }

    /// Imports a 2FAS plaintext backup file (FR-IM-5). An *encrypted*
    /// (password-protected) 2FAS backup fails with
    /// [`FfiVaultError::TwoFasEncrypted`] for the same reason as
    /// [`Self::import_aegis`] — no second KDF/cipher scheme added here.
    pub fn import_twofas(&self, text: String) -> Result<FfiThirdPartyImportResult, FfiVaultError> {
        let now = now_unix();
        let batch = import::parse_twofas_export(&text, now)?;
        let mut state = self.lock();
        let report = merge_and_persist(&mut state, &batch.entries)?;
        Ok(FfiThirdPartyImportResult {
            report: report.into(),
            total: batch.total as u32,
            skipped: batch.skipped.into_iter().map(FfiImportWarning::from).collect(),
        })
    }

    /// Imports a Proton Authenticator JSON export (FR-IM-5). A
    /// password-protected Proton Authenticator export fails with
    /// [`FfiVaultError::ProtonPasswordProtected`], for the same reason as
    /// [`Self::import_aegis`]/[`Self::import_twofas`].
    pub fn import_proton(&self, text: String) -> Result<FfiThirdPartyImportResult, FfiVaultError> {
        let now = now_unix();
        let batch = import::parse_proton_export(&text, now)?;
        let mut state = self.lock();
        let report = merge_and_persist(&mut state, &batch.entries)?;
        Ok(FfiThirdPartyImportResult {
            report: report.into(),
            total: batch.total as u32,
            skipped: batch.skipped.into_iter().map(FfiImportWarning::from).collect(),
        })
    }

    /// Imports an Ente Auth plaintext export (FR-IM-5) — the same
    /// one-`otpauth://`-URI-per-line wire format `import_plain_otpauth_list`
    /// already handles (see `import::ente`'s module docs for why this
    /// isn't a second parser), exposed under its own name so a shell can
    /// label the Ente Auth import flow without the caller needing to know
    /// the two formats happen to coincide.
    pub fn import_ente(&self, text: String) -> Result<FfiPlainListImportResult, FfiVaultError> {
        let now = now_unix();
        // The only error an Ente export can have is being over the import
        // limits, as for `import_plain_otpauth_list`.
        let batch = import::parse_ente_export(&text, now)?;
        let mut state = self.lock();
        let report = merge_and_persist(&mut state, &batch.entries)?;
        Ok(FfiPlainListImportResult {
            report: report.into(),
            bad_lines: batch.bad_lines.into_iter().map(FfiBadLine::from).collect(),
        })
    }

    /// Exports this handle's current in-memory entries as a plaintext
    /// `otpauth://` list, one URI per line (FR-EX-3) — the exact shape
    /// `import_plain_otpauth_list` reads back (FR-IM-3), so this is the
    /// "copy my codes to another app" round trip in one line per entry.
    ///
    /// **This is not passphrase-protected.** Every secret in this handle
    /// is in the returned text, readable by anything that can read it.
    /// Unlike [`Self::export_to_passphrase`], this method does not ask for
    /// a passphrase and does not check anything about who is calling it —
    /// requiring re-authentication before calling this, and showing the
    /// user an explicit "this file is unprotected" warning, is the
    /// *shell's* responsibility (FR-EX-3), exactly as it already is for
    /// show-as-QR and delete (FR-LK-5) and for `export_to_passphrase`'s own
    /// passphrase-strength guidance.
    pub fn export_otpauth_list(&self) -> String {
        let state = self.lock();
        state
            .contents
            .entries
            .iter()
            .map(|e| uri::to_otpauth_uri(&entry_to_uri_draft(e)))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Exports this handle's current in-memory entries as a plaintext CXF
    /// 1.0 JSON file (FR-EX-3). HOTP entries are excluded (CXF 1.0 has no
    /// HOTP credential type) and counted in the result's `skipped_hotp`,
    /// never silently dropped (`FORMAT.md` §8).
    ///
    /// **This is not passphrase-protected**, for the same reason and with
    /// the same shell-side re-authentication/warning responsibility as
    /// [`Self::export_otpauth_list`] above.
    pub fn export_cxf(&self) -> FfiCxfExportResult {
        let state = self.lock();
        let now = now_unix();
        let export = import::write_cxf(&state.contents.entries, "Ferrum Authenticator", now.max(0) as u64);
        FfiCxfExportResult {
            data: export.json.into_bytes(),
            exported: export.exported as u32,
            skipped_hotp: export.skipped_hotp as u32,
        }
    }

    /// FR-EX-2's backup-reminder banner needs "has anything changed since
    /// the last export" — the shell already tracks the last-export
    /// timestamp itself (nothing here persists one), and already has each
    /// entry's `updated_at` via [`FfiEntry`]; this is a convenience so the
    /// shell doesn't have to call `list_entries` and compare timestamps
    /// itself. Tombstoned entries count too — a delete also means the
    /// last export is stale.
    pub fn has_changed_since(&self, unix_time: i64) -> bool {
        let state = self.lock();
        // A change is an entry touched since then — added, edited, restored
        // by an import — or one deleted since then.
        state.contents.entries.iter().any(|e| e.updated_at > unix_time)
            || state.contents.tombstones.iter().any(|t| t.deleted_at > unix_time)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{FfiAlgorithm, FfiOtpType};

    fn unique_temp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let unique = format!(
            "ferrum-ffi-test-{name}-{}-{}.vault",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        p.push(unique);
        p
    }

    fn sample_draft() -> FfiEntryDraft {
        FfiEntryDraft {
            otp_type: FfiOtpType::Totp,
            issuer: Some("Example".to_string()),
            account: "alice@example.com".to_string(),
            secret_base32: "JBSWY3DPEHPK3PXP".to_string(),
            algorithm: FfiAlgorithm::Sha1,
            digits: 6,
            period_secs: Some(30),
            counter: None,
        }
    }

    #[test]
    fn new_vault_starts_empty_when_no_file_exists() {
        let path = unique_temp_path("empty");
        let key = vec![0x42u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        assert!(handle.list_entries().is_empty());
        // Nothing should be written until the first mutation.
        assert!(!path.exists());
    }

    #[test]
    fn new_vault_rejects_wrong_length_key() {
        // `VaultHandle` deliberately has no `Debug` impl (it would have to
        // either derive through to `Entry::secret` or hand-roll an opaque
        // one for no real benefit), so `.unwrap_err()` isn't available
        // here — match explicitly instead of giving it one just for tests.
        let path = unique_temp_path("badkey");
        match VaultHandle::new(path.to_string_lossy().to_string(), vec![0u8; 10]) {
            Ok(_) => panic!("expected InvalidKeyLength"),
            Err(e) => assert_eq!(e, FfiVaultError::InvalidKeyLength(10)),
        }
    }

    #[test]
    fn add_entry_persists_and_list_entries_returns_it() {
        let path = unique_temp_path("add-list");
        let key = vec![0x11u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();

        let saved = handle.add_entry(sample_draft()).unwrap();
        assert_eq!(saved.account, "alice@example.com");
        assert_eq!(saved.issuer, Some("Example".to_string()));
        assert!(!saved.id.is_empty());
        assert!(saved.created_at > 0);
        assert_eq!(saved.created_at, saved.updated_at);

        let listed = handle.list_entries();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, saved.id);
        assert!(path.exists(), "add_entry must write the file to disk");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn current_code_matches_rfc6238_vector_for_a_saved_entry() {
        let path = unique_temp_path("current-code");
        let key = vec![0x22u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();

        // current_code uses "now", so just assert it's well-formed and
        // deterministic within the same call rather than pinning an exact
        // RFC value here (that's covered directly in `codegen`'s tests);
        // this test's job is proving the lookup-by-id and secret decode
        // plumbing work end to end.
        let code1 = handle.current_code(saved.id.clone()).unwrap();
        let code2 = handle.current_code(saved.id).unwrap();
        assert_eq!(code1.code.len(), 6);
        assert!(code1.code.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(code1, code2, "same entry, same instant (to the second) => same code");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn current_code_rejects_unknown_entry_id() {
        let path = unique_temp_path("unknown-id");
        let key = vec![0x33u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let err = handle
            .current_code(Uuid::new_v4().to_string())
            .unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);
    }

    #[test]
    fn next_code_matches_compute_code_for_the_following_totp_period() {
        let path = unique_temp_path("next-code-totp");
        let key = vec![0x24u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();

        // `next_code` reads the wall clock internally, exactly like
        // `current_code` — the exact second it lands on isn't under this
        // test's control, but the formula it must follow is: `compute_code`
        // at `now + period`, for the *entry's* period (30s, per
        // `sample_draft`). Rather than pin a single `now` and risk a flake
        // if the wall clock crosses a period boundary between capturing it
        // and the call landing, bracket the call with a `before`/`after`
        // timestamp and accept any period-boundary outcome in that window
        // — this stays deterministic without needing an injectable clock.
        let period = sample_draft().period_secs.unwrap();
        let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let next = handle.next_code(saved.id).unwrap();
        let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

        let expected_codes: Vec<String> = (before..=after)
            .map(|t| {
                compute_code(
                    FfiOtpType::Totp,
                    "JBSWY3DPEHPK3PXP",
                    FfiAlgorithm::Sha1,
                    6,
                    Some(period),
                    None,
                    t + period,
                )
                .unwrap()
                .code
            })
            .collect();

        assert!(
            expected_codes.contains(&next.code),
            "next_code must equal compute_code's result at now + period, got {:?}, expected one of {:?}",
            next.code,
            expected_codes
        );
        assert_eq!(next.code.len(), 6);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn next_code_rejects_hotp_entry_with_a_specific_error() {
        let path = unique_temp_path("next-code-hotp");
        let key = vec![0x25u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();

        let mut draft = sample_draft();
        draft.otp_type = FfiOtpType::Hotp;
        draft.period_secs = None;
        draft.counter = Some(0);
        let saved = handle.add_entry(draft).unwrap();

        // HOTP has no "next" code without incrementing (and persisting)
        // its counter — a distinct, mutating action this read-only
        // preview must not perform — so this must be a specific error, not
        // a generic one and not a silently counter-advanced code.
        let err = handle.next_code(saved.id).unwrap_err();
        assert_eq!(err, FfiVaultError::NotApplicableForHotp);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn next_code_rejects_unknown_entry_id() {
        let path = unique_temp_path("next-code-unknown-id");
        let key = vec![0x26u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let err = handle
            .next_code(Uuid::new_v4().to_string())
            .unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);
    }

    // ---- generate_hotp_code (FR-AC-4: counter persists across an app
    // kill, not just in memory) ------------------------------------------

    /// RFC 4226 Appendix D's secret ("12345678901234567890", ASCII),
    /// Base32-encoded — the exact secret `codegen`'s own
    /// `generate_hotp_matches_rfc4226_vector_through_ffi` test uses, so a
    /// counter-N code produced through `generate_hotp_code` can be checked
    /// against the same published vector table.
    fn rfc4226_hotp_draft() -> FfiEntryDraft {
        let mut draft = sample_draft();
        draft.otp_type = FfiOtpType::Hotp;
        draft.period_secs = None;
        draft.counter = Some(0);
        draft.secret_base32 = uri::encode_base32_secret(b"12345678901234567890");
        draft
    }

    #[test]
    fn generate_hotp_code_matches_rfc4226_vectors_in_order_through_this_method() {
        // RFC 4226 Appendix D, SHA-1, 6 digits, counters 0..9.
        const RFC4226_CODES: [&str; 10] = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];

        let path = unique_temp_path("generate-hotp-rfc-vectors");
        let key = vec![0x30u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let saved = handle.add_entry(rfc4226_hotp_draft()).unwrap();

        for expected in RFC4226_CODES {
            let code = handle.generate_hotp_code(saved.id.clone()).unwrap();
            assert_eq!(
                code.code, expected,
                "generate_hotp_code must reproduce otp::next_hotp's output unchanged"
            );
            assert_eq!(code.valid_until, u64::MAX);
        }

        // After 10 calls the persisted counter must be exactly 10 — proves
        // this wiring advances the counter one step per call, not more,
        // not less, not silently transforming it.
        let listed = handle.list_entries();
        assert_eq!(listed.len(), 1);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn generate_hotp_code_advances_the_persisted_counter_and_the_entry_reflects_it() {
        let path = unique_temp_path("generate-hotp-advance");
        let key = vec![0x31u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let saved = handle.add_entry(rfc4226_hotp_draft()).unwrap();

        let first = handle.generate_hotp_code(saved.id.clone()).unwrap();
        let second = handle.generate_hotp_code(saved.id.clone()).unwrap();

        // RFC 4226's own vector table (counters 0 and 1) guarantees these
        // two specific codes are distinct, so asserting inequality here is
        // sound, not just probabilistically likely.
        assert_ne!(first.code, second.code);
        assert_eq!(first.code, "755224");
        assert_eq!(second.code, "287082");

        // list_entries doesn't expose the raw counter (FfiEntry has no
        // such field), but a third call proves the counter kept moving
        // forward rather than resetting or sticking — RFC vector for
        // counter 2.
        let third = handle.generate_hotp_code(saved.id).unwrap();
        assert_eq!(third.code, "359152");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn generate_hotp_code_counter_survives_an_app_kill() {
        let path = unique_temp_path("generate-hotp-survives-kill");
        let key = vec![0x32u8; 32];

        let saved_id = {
            let handle = VaultHandle::new(path.to_string_lossy().to_string(), key.clone()).unwrap();
            let saved = handle.add_entry(rfc4226_hotp_draft()).unwrap();

            // Exactly one call before the "kill" — this is FR-AC-4's
            // literal scenario: a code was shown once, then the app died.
            let shown = handle.generate_hotp_code(saved.id.clone()).unwrap();
            assert_eq!(shown.code, "755224");

            saved.id
            // `handle` is dropped here, simulating the app going away
            // immediately after the code was shown.
        };

        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();

        // The persisted counter must reflect the one call (next_counter =
        // 1), not the pre-call value (0) and not a reset back to 0. The
        // only externally observable proof is: generating again now must
        // produce the counter-1 code, not a repeat of the counter-0 code.
        let next = reopened.generate_hotp_code(saved_id).unwrap();
        assert_eq!(
            next.code, "287082",
            "counter must have survived the simulated app kill at next_counter=1, not reset to 0"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn generate_hotp_code_rejects_totp_entry_with_a_specific_error() {
        let path = unique_temp_path("generate-hotp-rejects-totp");
        let key = vec![0x33u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();

        // sample_draft() is TOTP.
        let saved = handle.add_entry(sample_draft()).unwrap();

        let err = handle.generate_hotp_code(saved.id).unwrap_err();
        assert_eq!(err, FfiVaultError::NotApplicableForTotp);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn generate_hotp_code_rejects_unknown_entry_id() {
        let path = unique_temp_path("generate-hotp-unknown-id");
        let key = vec![0x34u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let err = handle
            .generate_hotp_code(Uuid::new_v4().to_string())
            .unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);
    }

    // ---- The persistence round trip this task specifically asks for:
    // create, add, list, drop, reopen with the same path+key, confirm the
    // entry survived. This is what actually proves `VaultHandle` persists
    // through the FFI-facing API end to end, not just that `vault`'s own
    // internal seal/open round trip works. ------------------------------

    #[test]
    fn vault_handle_round_trips_an_entry_across_a_new_handle_on_the_same_path_and_key() {
        let path = unique_temp_path("roundtrip");
        let key = vec![0x99u8; 32];

        let saved_id = {
            let handle = VaultHandle::new(path.to_string_lossy().to_string(), key.clone()).unwrap();
            let saved = handle.add_entry(sample_draft()).unwrap();
            assert_eq!(handle.list_entries().len(), 1);
            saved.id
            // `handle` is dropped here (end of scope), simulating the app
            // (or test process) going away between sessions.
        };

        assert!(path.exists());

        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let listed = reopened.list_entries();
        assert_eq!(listed.len(), 1, "entry must survive across handles on the same file");
        assert_eq!(listed[0].id, saved_id);
        assert_eq!(listed[0].account, "alice@example.com");
        assert_eq!(listed[0].issuer, Some("Example".to_string()));

        // And the reopened handle can still generate a code for it — the
        // decrypted secret made the round trip too, not just the metadata.
        let code = reopened.current_code(saved_id).unwrap();
        assert_eq!(code.code.len(), 6);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reopening_with_the_wrong_key_fails_cleanly() {
        let path = unique_temp_path("wrongkey");
        let right_key = vec![0x55u8; 32];
        let wrong_key = vec![0x56u8; 32];

        {
            let handle =
                VaultHandle::new(path.to_string_lossy().to_string(), right_key).unwrap();
            handle.add_entry(sample_draft()).unwrap();
        }

        match VaultHandle::new(path.to_string_lossy().to_string(), wrong_key) {
            Ok(_) => panic!("expected Tampered"),
            Err(e) => assert_eq!(e, FfiVaultError::Tampered),
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn add_entry_twice_persists_both_and_assigns_distinct_ids() {
        let path = unique_temp_path("two-entries");
        let key = vec![0x77u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key.clone()).unwrap();

        let first = handle.add_entry(sample_draft()).unwrap();
        let mut second_draft = sample_draft();
        second_draft.account = "bob@example.com".to_string();
        let second = handle.add_entry(second_draft).unwrap();

        assert_ne!(first.id, second.id);

        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let listed = reopened.list_entries();
        assert_eq!(listed.len(), 2);

        let _ = std::fs::remove_file(&path);
    }

    // ---- Export / import (S5: FR-EX-1, FR-IM-1, FR-IM-2, FR-IM-3) -------

    #[test]
    fn export_rejects_passphrase_shorter_than_the_minimum() {
        let path = unique_temp_path("export-short-passphrase");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x01u8; 32]).unwrap();
        handle.add_entry(sample_draft()).unwrap();

        let err = handle.export_to_passphrase("short one".to_string()).unwrap_err();
        assert_eq!(err, FfiVaultError::PassphraseTooShort { min: 12, got: 9 });

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_then_import_into_a_fresh_handle_round_trips_entries() {
        let export_path = unique_temp_path("export-source");
        let import_path = unique_temp_path("export-target");

        let source = VaultHandle::new(export_path.to_string_lossy().to_string(), vec![0x02u8; 32]).unwrap();
        let saved = source.add_entry(sample_draft()).unwrap();

        let exported_bytes = source
            .export_to_passphrase("correct horse battery staple".to_string())
            .unwrap();

        let target = VaultHandle::new(import_path.to_string_lossy().to_string(), vec![0x03u8; 32]).unwrap();
        assert!(target.list_entries().is_empty());

        let report = target
            .import_ferrumvault(exported_bytes, "correct horse battery staple".to_string())
            .unwrap();
        assert_eq!(report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });

        let listed = target.list_entries();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, saved.id);
        assert_eq!(listed[0].account, "alice@example.com");

        // And the imported entry's secret made the trip too, not just its
        // metadata — a code can be generated for it.
        let code = target.current_code(saved.id).unwrap();
        assert_eq!(code.code.len(), 6);

        let _ = std::fs::remove_file(&export_path);
        let _ = std::fs::remove_file(&import_path);
    }

    #[test]
    fn importing_a_ferrumvault_with_the_wrong_passphrase_fails_without_mutating_the_vault() {
        let export_path = unique_temp_path("wrongpass-source");
        let import_path = unique_temp_path("wrongpass-target");

        let source = VaultHandle::new(export_path.to_string_lossy().to_string(), vec![0x04u8; 32]).unwrap();
        source.add_entry(sample_draft()).unwrap();
        let exported_bytes = source
            .export_to_passphrase("correct horse battery staple".to_string())
            .unwrap();

        let target = VaultHandle::new(import_path.to_string_lossy().to_string(), vec![0x05u8; 32]).unwrap();
        let mut other_draft = sample_draft();
        other_draft.account = "pre-existing@example.com".to_string();
        let pre_existing = target.add_entry(other_draft).unwrap();
        assert_eq!(target.list_entries().len(), 1);

        let err = target
            .import_ferrumvault(exported_bytes, "wrong passphrase entirely".to_string())
            .unwrap_err();
        assert_eq!(err, FfiVaultError::WrongPassphrase);

        // Nothing already in the target vault was touched by the failed
        // import: still exactly the one pre-existing entry, same id.
        let listed = target.list_entries();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, pre_existing.id);

        // And re-opening from disk confirms the failed import never wrote
        // anything either.
        let reopened = VaultHandle::new(import_path.to_string_lossy().to_string(), vec![0x05u8; 32]).unwrap();
        assert_eq!(reopened.list_entries().len(), 1);

        let _ = std::fs::remove_file(&export_path);
        let _ = std::fs::remove_file(&import_path);
    }

    #[test]
    fn importing_the_same_ferrumvault_twice_does_not_duplicate_entries() {
        let export_path = unique_temp_path("reimport-source");
        let import_path = unique_temp_path("reimport-target");

        let source = VaultHandle::new(export_path.to_string_lossy().to_string(), vec![0x06u8; 32]).unwrap();
        source.add_entry(sample_draft()).unwrap();
        let exported_bytes = source
            .export_to_passphrase("correct horse battery staple".to_string())
            .unwrap();

        let target = VaultHandle::new(import_path.to_string_lossy().to_string(), vec![0x07u8; 32]).unwrap();

        let first_report = target
            .import_ferrumvault(exported_bytes.clone(), "correct horse battery staple".to_string())
            .unwrap();
        assert_eq!(first_report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(target.list_entries().len(), 1);

        // Importing the exact same export file again must not duplicate
        // the entry: same id, same updated_at -> "not newer" -> skipped
        // (FORMAT.md merge rule 1).
        let second_report = target
            .import_ferrumvault(exported_bytes, "correct horse battery staple".to_string())
            .unwrap();
        assert_eq!(second_report, FfiMergeReport { added: 0, updated: 0, skipped: 1 });
        assert_eq!(target.list_entries().len(), 1, "must not duplicate on reimport");

        let _ = std::fs::remove_file(&export_path);
        let _ = std::fs::remove_file(&import_path);
    }

    const GOOGLE_MIGRATION_FIXTURE: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/google_migration_sample.txt");
    const PLAIN_LIST_FIXTURE: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/plain_otpauth_list_sample.txt");

    #[test]
    fn import_google_migration_merges_supported_accounts_and_counts_unsupported() {
        let path = unique_temp_path("google-migration");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x08u8; 32]).unwrap();

        let migration_uri = std::fs::read_to_string(GOOGLE_MIGRATION_FIXTURE)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_string();

        let result = handle.import_google_migration(migration_uri).unwrap();
        assert_eq!(result.total, 4);
        assert_eq!(result.unsupported, 1, "the MD5 account must be skipped, not crashed on");
        assert_eq!(result.report, FfiMergeReport { added: 3, updated: 0, skipped: 0 });
        assert_eq!(result.batch_size, Some(1));
        assert_eq!(result.batch_index, Some(0));

        let listed = handle.list_entries();
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().any(|e| e.account == "alice@example.com"));
        assert!(listed.iter().any(|e| e.account == "bob@example.com"));
        assert!(listed.iter().any(|e| e.account == "carol@example.com"));
        assert!(listed.iter().all(|e| e.account != "dave@example.com"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_google_migration_rejects_garbage_without_mutating_the_vault() {
        let path = unique_temp_path("google-migration-garbage");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x09u8; 32]).unwrap();
        handle.add_entry(sample_draft()).unwrap();

        let err = handle
            .import_google_migration("https://not-a-migration-uri.example".to_string())
            .unwrap_err();
        assert!(matches!(err, FfiVaultError::MigrationWrongScheme(_)));
        assert_eq!(handle.list_entries().len(), 1, "a rejected migration URI must not touch the vault");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_plain_otpauth_list_merges_good_lines_and_reports_bad_ones() {
        let path = unique_temp_path("plain-list");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x0au8; 32]).unwrap();

        let text = std::fs::read_to_string(PLAIN_LIST_FIXTURE).unwrap();
        let result = handle.import_plain_otpauth_list(text).unwrap();

        assert_eq!(result.report, FfiMergeReport { added: 3, updated: 0, skipped: 0 });
        assert_eq!(result.bad_lines.len(), 3);
        for bad in &result.bad_lines {
            assert!(!bad.reason.is_empty());
            assert!(bad.line_number > 0);
        }

        let listed = handle.list_entries();
        assert_eq!(listed.len(), 3);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn has_changed_since_reflects_mutations_after_a_given_timestamp() {
        let path = unique_temp_path("has-changed-since");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x0bu8; 32]).unwrap();

        let far_future = i64::MAX;
        assert!(!handle.has_changed_since(far_future), "nothing changed after a timestamp in the far future");

        let far_past = 0;
        handle.add_entry(sample_draft()).unwrap();
        assert!(handle.has_changed_since(far_past), "the new entry's updated_at is after the far past");

        let _ = std::fs::remove_file(&path);
    }

    // ---- S6: CXF/Aegis/2FAS/Ente/Proton import, plaintext export --------

    const CXF_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/cxf_sample.json");
    const AEGIS_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/aegis_sample.json");
    const TWOFAS_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/twofas_sample.json");
    const ENTE_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/ente_plain_sample.txt");
    const PROTON_FIXTURE: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/proton_authenticator_sample.json");

    #[test]
    fn import_cxf_merges_totp_and_counts_hotp_as_skipped() {
        let path = unique_temp_path("import-cxf");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x10u8; 32]).unwrap();

        let text = std::fs::read_to_string(CXF_FIXTURE).unwrap();
        let result = handle.import_cxf(text).unwrap();

        assert_eq!(result.total, 3);
        assert_eq!(result.report, FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(result.skipped.len(), 1);
        assert!(result.skipped[0].reason.to_lowercase().contains("hotp"));

        let listed = handle.list_entries();
        assert_eq!(listed.len(), 2);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_cxf_rejects_garbage_without_mutating_the_vault() {
        let path = unique_temp_path("import-cxf-garbage");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x11u8; 32]).unwrap();
        handle.add_entry(sample_draft()).unwrap();

        let err = handle.import_cxf("not json".to_string()).unwrap_err();
        assert!(matches!(err, FfiVaultError::CxfMalformed(_)));
        assert_eq!(handle.list_entries().len(), 1, "a rejected CXF file must not touch the vault");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_aegis_merges_totp_and_hotp_and_counts_steam_as_skipped() {
        let path = unique_temp_path("import-aegis");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x12u8; 32]).unwrap();

        let text = std::fs::read_to_string(AEGIS_FIXTURE).unwrap();
        let result = handle.import_aegis(text).unwrap();

        assert_eq!(result.total, 4);
        assert_eq!(result.report, FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(result.skipped.len(), 2);

        let listed = handle.list_entries();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|e| e.account == "alice"));
        assert!(listed.iter().any(|e| e.account == "bob"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_aegis_rejects_an_encrypted_export_with_a_specific_error() {
        let path = unique_temp_path("import-aegis-encrypted");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x13u8; 32]).unwrap();

        let text = serde_json::json!({
            "version": 1,
            "header": { "slots": [{"type": 1}], "params": {"nonce": "x", "tag": "y"} },
            "db": "base64-ciphertext"
        })
        .to_string();
        let err = handle.import_aegis(text).unwrap_err();
        assert_eq!(err, FfiVaultError::AegisEncrypted);
        assert!(handle.list_entries().is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_twofas_merges_totp_and_hotp_and_counts_steam_as_skipped() {
        let path = unique_temp_path("import-twofas");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x14u8; 32]).unwrap();

        let text = std::fs::read_to_string(TWOFAS_FIXTURE).unwrap();
        let result = handle.import_twofas(text).unwrap();

        assert_eq!(result.total, 4);
        assert_eq!(result.report, FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(result.skipped.len(), 2);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_twofas_rejects_an_encrypted_backup_with_a_specific_error() {
        let path = unique_temp_path("import-twofas-encrypted");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x15u8; 32]).unwrap();

        let text = serde_json::json!({
            "services": [],
            "schemaVersion": 4,
            "servicesEncrypted": "Y2lwaGVydGV4dA==:c2FsdA==:aXY=",
        })
        .to_string();
        let err = handle.import_twofas(text).unwrap_err();
        assert_eq!(err, FfiVaultError::TwoFasEncrypted);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_proton_merges_totp_and_counts_steam_as_skipped() {
        let path = unique_temp_path("import-proton");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x16u8; 32]).unwrap();

        let text = std::fs::read_to_string(PROTON_FIXTURE).unwrap();
        let result = handle.import_proton(text).unwrap();

        assert_eq!(result.total, 3);
        assert_eq!(result.report, FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(result.skipped.len(), 1);
        assert!(result.skipped[0].reason.to_lowercase().contains("steam"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_proton_rejects_a_password_protected_export_with_a_specific_error() {
        let path = unique_temp_path("import-proton-password");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x17u8; 32]).unwrap();

        let text = serde_json::json!({ "salt": "c29tZXNhbHQ=" }).to_string();
        let err = handle.import_proton(text).unwrap_err();
        assert_eq!(err, FfiVaultError::ProtonPasswordProtected);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_ente_merges_totp_and_reports_counterless_hotp_as_a_bad_line() {
        let path = unique_temp_path("import-ente");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x18u8; 32]).unwrap();

        let text = std::fs::read_to_string(ENTE_FIXTURE).unwrap();
        let result = handle.import_ente(text).unwrap();

        assert_eq!(result.report, FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(result.bad_lines.len(), 1);
        assert!(result.bad_lines[0].reason.to_lowercase().contains("counter"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_otpauth_list_round_trips_through_import_plain_otpauth_list() {
        let source_path = unique_temp_path("export-otpauth-list-source");
        let target_path = unique_temp_path("export-otpauth-list-target");

        let source = VaultHandle::new(source_path.to_string_lossy().to_string(), vec![0x19u8; 32]).unwrap();
        source.add_entry(sample_draft()).unwrap();
        let mut hotp_draft = sample_draft();
        hotp_draft.account = "hotp-user".to_string();
        hotp_draft.otp_type = FfiOtpType::Hotp;
        hotp_draft.period_secs = None;
        hotp_draft.counter = Some(3);
        source.add_entry(hotp_draft).unwrap();

        let text = source.export_otpauth_list();
        assert_eq!(text.lines().count(), 2, "one otpauth:// line per live entry");
        assert!(text.lines().all(|line| line.starts_with("otpauth://")));

        let target = VaultHandle::new(target_path.to_string_lossy().to_string(), vec![0x1au8; 32]).unwrap();
        let result = target.import_plain_otpauth_list(text).unwrap();
        assert_eq!(result.report, FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert!(result.bad_lines.is_empty());

        let listed = target.list_entries();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|e| e.account == "alice@example.com"));
        assert!(listed.iter().any(|e| e.account == "hotp-user"));

        let _ = std::fs::remove_file(&source_path);
        let _ = std::fs::remove_file(&target_path);
    }

    #[test]
    fn export_otpauth_list_excludes_deleted_entries_and_is_empty_for_an_empty_vault() {
        let path = unique_temp_path("export-otpauth-list-empty");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x1bu8; 32]).unwrap();
        assert_eq!(handle.export_otpauth_list(), "");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_cxf_excludes_hotp_counts_it_and_round_trips_through_import_cxf() {
        let source_path = unique_temp_path("export-cxf-source");
        let target_path = unique_temp_path("export-cxf-target");

        let source = VaultHandle::new(source_path.to_string_lossy().to_string(), vec![0x1cu8; 32]).unwrap();
        source.add_entry(sample_draft()).unwrap();
        let mut hotp_draft = sample_draft();
        hotp_draft.account = "hotp-user".to_string();
        hotp_draft.otp_type = FfiOtpType::Hotp;
        hotp_draft.period_secs = None;
        hotp_draft.counter = Some(3);
        source.add_entry(hotp_draft).unwrap();

        let export = source.export_cxf();
        assert_eq!(export.exported, 1);
        assert_eq!(export.skipped_hotp, 1, "CXF has no HOTP credential type; it must be counted, not dropped silently");

        let target = VaultHandle::new(target_path.to_string_lossy().to_string(), vec![0x1du8; 32]).unwrap();
        let text = String::from_utf8(export.data).unwrap();
        let result = target.import_cxf(text).unwrap();
        assert_eq!(result.report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });

        let listed = target.list_entries();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].account, "alice@example.com");

        let _ = std::fs::remove_file(&source_path);
        let _ = std::fs::remove_file(&target_path);
    }

    // ---- S6: update_entry, favorite/reorder, delete_entry,
    // entry_otpauth_uri, find_duplicate (FR-OR-2 through FR-OR-5, FR-AC-6) -

    #[test]
    fn update_entry_changes_issuer_account_note_and_bumps_updated_at() {
        let path = unique_temp_path("update-entry-happy");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x20u8; 32]).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();
        let original_updated_at = saved.updated_at;

        let updated = handle
            .update_entry(
                saved.id.clone(),
                Some("New Issuer".to_string()),
                "new-account@example.com".to_string(),
                Some("a note".to_string()),
            )
            .unwrap();

        assert_eq!(updated.id, saved.id);
        assert_eq!(updated.issuer, Some("New Issuer".to_string()));
        assert_eq!(updated.account, "new-account@example.com");
        assert_eq!(updated.note, Some("a note".to_string()));
        assert!(updated.updated_at >= original_updated_at);
        assert_eq!(updated.created_at, saved.created_at, "created_at must never change");

        // And the underlying secret/algorithm/digits still generate the
        // same code as before the update — update_entry's own signature has
        // no parameter that could have changed them, but confirm the
        // behavior too, not just the type signature.
        let code = handle.current_code(saved.id).unwrap();
        assert_eq!(code.code.len(), 6);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn update_entry_signature_has_no_way_to_pass_secret_algorithm_digits_period_or_counter() {
        // This is a compile-time assertion, not a runtime one: `update_entry`
        // takes exactly (id, issuer, account, note). If a future edit added
        // a `secret`/`algorithm`/`digits`/`period`/`counter` parameter, this
        // call site would stop compiling with this exact argument list,
        // which is the point — there is no way to even attempt changing
        // those fields through this method, not just a convention not to.
        let path = unique_temp_path("update-entry-signature");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x21u8; 32]).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();

        let _: FfiEntry = handle
            .update_entry(saved.id, Some("Issuer".to_string()), "account".to_string(), None)
            .unwrap();

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn update_entry_rejects_unknown_id_without_mutating_the_vault() {
        let path = unique_temp_path("update-entry-unknown");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x22u8; 32]).unwrap();
        handle.add_entry(sample_draft()).unwrap();

        let err = handle
            .update_entry(Uuid::new_v4().to_string(), None, "x".to_string(), None)
            .unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);
        assert_eq!(handle.list_entries().len(), 1);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn set_favorite_sorts_favorites_above_non_favorites_and_survives_reopen() {
        let path = unique_temp_path("set-favorite");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x23u8; 32]).unwrap();

        let first = handle.add_entry(sample_draft()).unwrap();
        let mut second_draft = sample_draft();
        second_draft.account = "bob@example.com".to_string();
        let second = handle.add_entry(second_draft).unwrap();

        // Favorite the entry added *second* — if favorite status didn't
        // override insertion order, it would still list after `first`.
        let favorited = handle.set_favorite(second.id.clone(), true).unwrap();
        assert!(favorited.favorite);

        let listed = handle.list_entries();
        assert_eq!(listed[0].id, second.id, "the favorite must sort first");
        assert_eq!(listed[1].id, first.id);

        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x23u8; 32]).unwrap();
        let listed_again = reopened.list_entries();
        assert_eq!(listed_again[0].id, second.id, "favorite status must survive a reopen from disk");
        assert!(listed_again[0].favorite);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn set_favorite_rejects_unknown_id() {
        let path = unique_temp_path("set-favorite-unknown");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x24u8; 32]).unwrap();
        let err = handle.set_favorite(Uuid::new_v4().to_string(), true).unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reorder_persists_a_new_order_and_survives_reopen_and_export_import_round_trip() {
        let path = unique_temp_path("reorder");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x25u8; 32]).unwrap();

        let first = handle.add_entry(sample_draft()).unwrap();
        let mut second_draft = sample_draft();
        second_draft.account = "bob@example.com".to_string();
        let second = handle.add_entry(second_draft).unwrap();
        let mut third_draft = sample_draft();
        third_draft.account = "carol@example.com".to_string();
        let third = handle.add_entry(third_draft).unwrap();

        // Reverse the natural (insertion) order.
        handle
            .reorder(vec![third.id.clone(), second.id.clone(), first.id.clone()])
            .unwrap();

        let listed = handle.list_entries();
        assert_eq!(listed.iter().map(|e| e.id.clone()).collect::<Vec<_>>(), vec![
            third.id.clone(),
            second.id.clone(),
            first.id.clone(),
        ]);

        // Survives a reopen from disk.
        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x25u8; 32]).unwrap();
        let listed_again = reopened.list_entries();
        assert_eq!(
            listed_again.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
            vec![third.id.clone(), second.id.clone(), first.id.clone()]
        );

        // And survives an export/import round trip into a fresh vault: the
        // `sort` field travels with the entry, like any other field.
        let exported = reopened
            .export_to_passphrase("correct horse battery staple".to_string())
            .unwrap();
        let target_path = unique_temp_path("reorder-target");
        let target = VaultHandle::new(target_path.to_string_lossy().to_string(), vec![0x26u8; 32]).unwrap();
        target
            .import_ferrumvault(exported, "correct horse battery staple".to_string())
            .unwrap();
        let imported_listing = target.list_entries();
        assert_eq!(
            imported_listing.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
            vec![third.id, second.id, first.id]
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&target_path);
    }

    #[test]
    fn reorder_rejects_an_unknown_id_without_mutating_the_vault() {
        let path = unique_temp_path("reorder-unknown");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x27u8; 32]).unwrap();
        let first = handle.add_entry(sample_draft()).unwrap();

        let err = handle
            .reorder(vec![first.id.clone(), Uuid::new_v4().to_string()])
            .unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);

        // The valid id's sort must not have been changed by the rejected call.
        let listed = handle.list_entries();
        assert_eq!(listed[0].sort, 0);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn delete_entry_removes_from_list_and_the_delete_holds_across_a_reopen_and_an_export() {
        let path = unique_temp_path("delete-entry");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x28u8; 32]).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();
        assert_eq!(handle.list_entries().len(), 1);

        handle.delete_entry(saved.id.clone()).unwrap();
        assert!(handle.list_entries().is_empty(), "list_entries must never return a deleted entry");

        // The delete survives a reopen from disk (not just in-memory).
        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x28u8; 32]).unwrap();
        assert!(reopened.list_entries().is_empty(), "the delete must persist across a reopen");

        // A backup made after the delete does not hold the account (nor,
        // since 2026-12-11, any marker of it), so importing that backup
        // elsewhere cannot bring it there.
        let exported = reopened
            .export_to_passphrase("correct horse battery staple".to_string())
            .unwrap();
        let target_path = unique_temp_path("delete-entry-target");
        let target = VaultHandle::new(target_path.to_string_lossy().to_string(), vec![0x29u8; 32]).unwrap();
        target
            .import_ferrumvault(exported, "correct horse battery staple".to_string())
            .unwrap();
        assert!(
            target.list_entries().is_empty(),
            "a backup made after the delete must not carry the deleted account anywhere"
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&target_path);
    }

    #[test]
    fn delete_entry_rejects_unknown_id() {
        let path = unique_temp_path("delete-entry-unknown");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x2au8; 32]).unwrap();
        let err = handle.delete_entry(Uuid::new_v4().to_string()).unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn delete_entry_is_not_reported_by_list_entries_even_after_a_second_delete_attempt() {
        let path = unique_temp_path("delete-entry-twice");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x2bu8; 32]).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();
        handle.delete_entry(saved.id.clone()).unwrap();

        // Deleting an already-deleted entry is "not found" (it's no longer
        // a live entry this method will touch), not a silent no-op success.
        let err = handle.delete_entry(saved.id).unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn entry_otpauth_uri_round_trips_through_uri_parse_otpauth() {
        let path = unique_temp_path("entry-otpauth-uri");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x2cu8; 32]).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();

        let generated = handle.entry_otpauth_uri(saved.id.clone()).unwrap();
        assert!(generated.starts_with("otpauth://totp/"));

        // A real round trip: uri::parse_otpauth must read this URI back
        // into exactly the same fields the entry was saved with.
        let reparsed = uri::parse_otpauth(&generated).unwrap();
        assert_eq!(reparsed.issuer, Some("Example".to_string()));
        assert_eq!(reparsed.account, "alice@example.com");
        assert_eq!(
            reparsed.secret,
            uri::decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap()
        );
        assert_eq!(reparsed.algorithm, otp::Algorithm::Sha1);
        assert_eq!(reparsed.digits, 6);
        assert_eq!(reparsed.period_secs, Some(30));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn entry_otpauth_uri_rejects_unknown_id() {
        let path = unique_temp_path("entry-otpauth-uri-unknown");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x2du8; 32]).unwrap();
        let err = handle.entry_otpauth_uri(Uuid::new_v4().to_string()).unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn find_duplicate_true_positive_for_a_draft_matching_an_existing_entry() {
        let path = unique_temp_path("find-duplicate-positive");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x2eu8; 32]).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();

        // Same secret/issuer/account as the saved entry (sample_draft's own
        // values), but as a fresh, not-yet-saved draft.
        let draft = sample_draft();
        let found = handle.find_duplicate(draft).unwrap();
        assert_eq!(found.id, saved.id);
        assert_eq!(found.account, "alice@example.com");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn find_duplicate_return_type_structurally_cannot_carry_the_matched_entrys_secret() {
        // `FfiEntry` (this method's `Some(..)` payload) has no `secret`
        // field at all — this is a compile-time guarantee, not a runtime
        // check: there is no field here a caller could read a secret out
        // of, matching every other read-back of a saved entry in this
        // crate (invariant I2). The runtime assertions above already prove
        // *which* entry matches; this test documents *why* that match can
        // never leak the secret that made it match.
        let path = unique_temp_path("find-duplicate-no-secret-field");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x31u8; 32]).unwrap();
        handle.add_entry(sample_draft()).unwrap();

        let found: FfiEntry = handle.find_duplicate(sample_draft()).unwrap();
        // `found.secret` would simply not compile if `FfiEntry` had such a
        // field under a different name; asserting on its known fields is
        // the closest runtime stand-in for "no secret traveled here".
        assert_eq!(found.account, "alice@example.com");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn find_duplicate_near_miss_same_issuer_account_different_secret_is_not_a_duplicate() {
        let path = unique_temp_path("find-duplicate-near-miss");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x2fu8; 32]).unwrap();
        handle.add_entry(sample_draft()).unwrap();

        let mut different_secret_draft = sample_draft();
        different_secret_draft.secret_base32 = "KRSXG5CTMVRXEZLU".to_string();
        assert!(handle.find_duplicate(different_secret_draft).is_none());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn find_duplicate_returns_none_for_an_empty_vault() {
        let path = unique_temp_path("find-duplicate-empty");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x30u8; 32]).unwrap();
        assert!(handle.find_duplicate(sample_draft()).is_none());
        let _ = std::fs::remove_file(&path);
    }

    // =====================================================================
    // Review fixes of 2026-12-11
    // =====================================================================

    /// A fresh, empty directory that belongs to one test alone, so the test
    /// can say exactly which files a write left behind (and can make the
    /// directory itself unwritable without disturbing any other test).
    fn unique_temp_dir(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "ferrum-ffi-test-dir-{name}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const VAULT_FILE_NAME: &str = "vault.ferrumvault";

    fn file_names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        names
    }

    fn open_handle(path: &Path, key: &[u8]) -> std::sync::Arc<VaultHandle> {
        VaultHandle::new(path.to_string_lossy().to_string(), key.to_vec())
            .unwrap_or_else(|e| panic!("the vault must open: {e}"))
    }

    // ---- 1. An import can never leave the vault unopenable ---------------

    const AEGIS_COLLIDING_FIXTURE: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/aegis_colliding_keys.json");
    const TWOFAS_COLLIDING_FIXTURE: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/twofas_colliding_keys.json");
    const CXF_COLLIDING_FIXTURE: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/cxf_colliding_keys.json");
    const PROTON_COLLIDING_FIXTURE: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../import/tests/fixtures/proton_colliding_keys.json");

    /// The whole user-visible sequence of the bug: import a third-party
    /// file whose records carry extra keys named like Ferrum's own entry
    /// fields, let the session end, and launch again. Before the fix the
    /// import "succeeded" and the second `VaultHandle::new` failed with
    /// `Malformed("payload is not valid JSON: duplicate field ...")` —
    /// permanently, with no other copy of the vault anywhere.
    fn assert_import_survives_a_relaunch(
        name: &str,
        fixture_path: &str,
        import: impl Fn(&VaultHandle, String) -> Result<FfiThirdPartyImportResult, FfiVaultError>,
        expected_accounts: [&str; 2],
    ) {
        let dir = unique_temp_dir(name);
        let path = dir.join(VAULT_FILE_NAME);
        let key = [0x5au8; 32];

        let imported = {
            let handle = open_handle(&path, &key);
            let text = std::fs::read_to_string(fixture_path).unwrap();
            let result = import(&handle, text).expect("the import itself must succeed");
            assert_eq!(result.report, FfiMergeReport { added: 2, updated: 0, skipped: 0 });
            assert!(result.skipped.is_empty());
            handle.list_entries()
            // `handle` is dropped here: the session ends.
        };
        assert_eq!(imported.len(), 2);

        // The next launch: same path, same key. This is the line that
        // failed before the fix.
        let reopened = open_handle(&path, &key);
        let listed = reopened.list_entries();

        assert_eq!(listed, imported, "the reopened vault must hold exactly what was imported");
        for account in expected_accounts {
            let entry = listed
                .iter()
                .find(|e| e.account == account)
                .unwrap_or_else(|| panic!("account {account:?} must still be there after a relaunch"));
            assert_eq!(entry.note.as_deref().filter(|n| n.contains("injected")), None);
            // And the secret came through intact: a code can be generated.
            let code = reopened.current_code(entry.id.clone()).unwrap();
            assert_eq!(code.code.len() as u32, entry.digits);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_aegis_with_colliding_keys_survives_dropping_the_handle_and_reopening() {
        assert_import_survives_a_relaunch(
            "collide-aegis",
            AEGIS_COLLIDING_FIXTURE,
            |handle, text| handle.import_aegis(text),
            ["alice", "bob"],
        );
    }

    #[test]
    fn import_twofas_with_colliding_keys_survives_dropping_the_handle_and_reopening() {
        assert_import_survives_a_relaunch(
            "collide-twofas",
            TWOFAS_COLLIDING_FIXTURE,
            |handle, text| handle.import_twofas(text),
            ["alice", "carol"],
        );
    }

    #[test]
    fn import_cxf_with_colliding_keys_survives_dropping_the_handle_and_reopening() {
        assert_import_survives_a_relaunch(
            "collide-cxf",
            CXF_COLLIDING_FIXTURE,
            |handle, text| handle.import_cxf(text),
            ["alice@example.com", "bob@example.com"],
        );
    }

    #[test]
    fn import_proton_with_colliding_keys_survives_dropping_the_handle_and_reopening() {
        assert_import_survives_a_relaunch(
            "collide-proton",
            PROTON_COLLIDING_FIXTURE,
            |handle, text| handle.import_proton(text),
            ["alice", "work"],
        );
    }

    fn sample_vault_entry(account: &str) -> vault::Entry {
        vault::Entry {
            id: Uuid::new_v4(),
            entry_type: vault::EntryType::Totp,
            issuer: Some("Example".to_string()),
            account: account.to_string(),
            secret: "JBSWY3DPEHPK3PXP".to_string(),
            algorithm: vault::Algorithm::Sha1,
            digits: 6,
            period: Some(30),
            counter: None,
            note: None,
            favorite: false,
            sort: 0,
            created_at: 1,
            updated_at: 1,
            ext: Default::default(),
        }
    }

    /// A vault of `accounts` and nothing else.
    fn vault_of(accounts: &[&str]) -> vault::VaultContents {
        vault::VaultContents::with_entries(Uuid::new_v4(), accounts.iter().map(|a| sample_vault_entry(a)).collect())
    }

    #[test]
    fn verify_sealed_accepts_only_bytes_that_read_back_as_the_vault_that_was_meant() {
        let key = crypto::VaultKey::from_bytes([0x61; crypto::KEY_LEN]);
        let other_key = crypto::VaultKey::from_bytes([0x62; crypto::KEY_LEN]);
        let mut meant = vault_of(&["alice@example.com", "bob@example.com"]);
        meant.tombstones.push(vault::Tombstone { id: Uuid::new_v4(), deleted_at: 5 });
        meant.carried.file_fields.insert("future_top_level".to_string(), serde_json::json!({ "a": 1 }));
        meant.carried.payload_fields.insert("future_payload_field".to_string(), serde_json::json!("keep me"));
        meant.carried.slots.push(vault::Slot {
            slot_type: "device".to_string(),
            fields: [("blob".to_string(), serde_json::json!("opaque"))].into(),
        });
        let sealed = vault::seal_vault(&meant, &key).unwrap();

        assert_eq!(verify_sealed(&sealed, &key, &meant), Ok(()));

        let rejected = FfiVaultError::Malformed(SEAL_VERIFICATION_FAILED.to_string());
        let differing = |change: &dyn Fn(&mut vault::VaultContents)| {
            let mut other = meant.clone();
            change(&mut other);
            other
        };
        // Reads back, but not as what was supposed to be in it: an entry
        // more or fewer…
        assert_eq!(verify_sealed(&sealed, &key, &differing(&|v| { v.entries.pop(); })), Err(rejected.clone()));
        assert_eq!(
            verify_sealed(&sealed, &key, &differing(&|v| v.entries.push(sample_vault_entry("c@example.com")))),
            Err(rejected.clone())
        );
        // …a tombstone missing, extra or changed…
        assert_eq!(verify_sealed(&sealed, &key, &differing(&|v| v.tombstones.clear())), Err(rejected.clone()));
        assert_eq!(verify_sealed(&sealed, &key, &differing(&|v| v.tombstones[0].deleted_at = 6)), Err(rejected.clone()));
        // …or anything carried for a later version dropped or altered, at
        // any of the three levels. A save that loses one of these is the
        // defect of 2026-12-11; it is refused, not written.
        assert_eq!(
            verify_sealed(&sealed, &key, &differing(&|v| v.carried.file_fields.clear())),
            Err(rejected.clone())
        );
        assert_eq!(
            verify_sealed(&sealed, &key, &differing(&|v| v.carried.payload_fields.clear())),
            Err(rejected.clone())
        );
        assert_eq!(verify_sealed(&sealed, &key, &differing(&|v| v.carried.slots.clear())), Err(rejected.clone()));
        assert_eq!(
            verify_sealed(
                &sealed,
                &key,
                &differing(&|v| {
                    v.carried.slots[0].fields.insert("blob".to_string(), serde_json::json!("changed"));
                })
            ),
            Err(rejected.clone())
        );
        assert_eq!(verify_sealed(&sealed, &key, &differing(&|v| v.vault_id = Uuid::new_v4())), Err(rejected.clone()));
        // Does not read back at all.
        assert_eq!(verify_sealed(&sealed, &other_key, &meant), Err(rejected.clone()));
        assert_eq!(verify_sealed(&sealed[..sealed.len() / 2], &key, &meant), Err(rejected.clone()));
        assert_eq!(verify_sealed(b"not a vault", &key, &vault_of(&[])), Err(rejected));
    }

    #[test]
    fn a_failed_read_back_reports_one_fixed_message_with_nothing_from_the_vault_in_it() {
        // (I2) The underlying cause of a failed read-back can be a parse
        // error on the *decrypted* payload, and serde's text for one can
        // quote the payload's field names and values. `verify_sealed`
        // therefore reports one constant message whatever the cause; this
        // pins that the constant is what comes back, and what it says.
        let key = crypto::VaultKey::from_bytes([0x63; crypto::KEY_LEN]);
        let mut entry = sample_vault_entry("alice@example.com");
        entry
            .ext
            .insert("some_future_field".to_string(), serde_json::json!("MARKER-VALUE-FROM-PAYLOAD"));
        let sealed = vault::seal_vault(&vault::VaultContents::with_entries(Uuid::new_v4(), vec![entry]), &key).unwrap();

        let err = verify_sealed(&sealed, &key, &vault_of(&["one", "two"])).unwrap_err();
        assert_eq!(err, FfiVaultError::Malformed(SEAL_VERIFICATION_FAILED.to_string()));

        let text = err.to_string();
        assert!(text.contains("nothing was written"), "the message must say the vault is safe: {text}");
        for from_the_vault in ["MARKER-VALUE-FROM-PAYLOAD", "JBSWY3DPEHPK3PXP", "alice@example.com", "some_future_field"]
        {
            assert!(!text.contains(from_the_vault), "the error must not quote the vault's contents");
        }
    }

    #[test]
    fn a_failed_read_back_writes_nothing_at_all() {
        let dir = unique_temp_dir("verify-then-replace");
        let path = dir.join(VAULT_FILE_NAME);
        let key_bytes = [0x64u8; 32];
        let key = crypto::VaultKey::from_bytes(key_bytes);

        // A real, healthy vault file on disk.
        open_handle(&path, &key_bytes).add_entry(sample_draft()).unwrap();
        let before = std::fs::read(&path).unwrap();

        // Bytes that will not read back under this vault's key (sealed
        // under another one), offered as the vault's next contents.
        let mallory = vault_of(&["mallory@example.com"]);
        let unreadable = vault::seal_vault(&mallory, &crypto::VaultKey::from_bytes([0x65; crypto::KEY_LEN])).unwrap();

        let err = verify_then_replace(&path, &unreadable, &key, &mallory).unwrap_err();
        assert_eq!(err, FfiVaultError::Malformed(SEAL_VERIFICATION_FAILED.to_string()));

        assert_eq!(std::fs::read(&path).unwrap(), before, "the existing vault file must be untouched");
        assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()], "no temporary file may be created");
        // And it is still the vault it was.
        assert_eq!(open_handle(&path, &key_bytes).list_entries().len(), 1);

        // The same bytes, when they do read back, are written.
        let carol = vault_of(&["carol@example.com"]);
        let readable = vault::seal_vault(&carol, &key).unwrap();
        verify_then_replace(&path, &readable, &key, &carol).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), readable);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 2. Vault writes are atomic ---------------------------------------

    #[test]
    fn temp_path_is_the_vault_file_name_plus_a_suffix_in_the_same_directory() {
        let path = Path::new("/some/app/files").join(VAULT_FILE_NAME);
        let temp = temp_path_for(&path);
        assert_eq!(temp.parent(), path.parent(), "the temporary file must sit beside the vault");
        assert_eq!(temp.file_name().unwrap().to_string_lossy(), "vault.ferrumvault.tmp");
    }

    #[test]
    fn every_successful_mutation_leaves_only_the_vault_file_and_a_fresh_handle_reads_the_new_state() {
        let dir = unique_temp_dir("atomic-success");
        let path = dir.join(VAULT_FILE_NAME);
        let key = [0x66u8; 32];
        let only_the_vault = vec![VAULT_FILE_NAME.to_string()];

        let handle = open_handle(&path, &key);
        assert!(file_names_in(&dir).is_empty(), "nothing is written before the first mutation");

        let totp = handle.add_entry(sample_draft()).unwrap();
        assert_eq!(file_names_in(&dir), only_the_vault);
        let hotp = handle.add_entry(rfc4226_hotp_draft()).unwrap();
        assert_eq!(file_names_in(&dir), only_the_vault);

        handle
            .update_entry(totp.id.clone(), Some("Renamed".to_string()), "renamed@example.com".to_string(), None)
            .unwrap();
        assert_eq!(file_names_in(&dir), only_the_vault);
        handle.set_favorite(hotp.id.clone(), true).unwrap();
        assert_eq!(file_names_in(&dir), only_the_vault);
        handle.reorder(vec![hotp.id.clone(), totp.id.clone()]).unwrap();
        assert_eq!(file_names_in(&dir), only_the_vault);
        assert_eq!(handle.generate_hotp_code(hotp.id.clone()).unwrap().code, "755224");
        assert_eq!(file_names_in(&dir), only_the_vault);
        handle
            .import_plain_otpauth_list(std::fs::read_to_string(PLAIN_LIST_FIXTURE).unwrap())
            .unwrap();
        assert_eq!(file_names_in(&dir), only_the_vault);
        let imported_then_deleted = handle
            .list_entries()
            .into_iter()
            .find(|e| e.account == "carol@example.com")
            .expect("the plain list's HOTP line imported");
        handle.delete_entry(imported_then_deleted.id.clone()).unwrap();
        assert_eq!(file_names_in(&dir), only_the_vault);

        let expected = handle.list_entries();
        drop(handle);

        // What is on disk is the complete latest state, not some earlier one.
        let reopened = open_handle(&path, &key);
        assert_eq!(reopened.list_entries(), expected);
        let listed = reopened.list_entries();
        assert_eq!(listed.len(), 4, "two added + three imported - one deleted");
        assert_eq!(listed[0].id, hotp.id, "the favourite sorts first");
        assert_eq!(listed[0].counter, Some(1), "the advanced HOTP counter is on disk");
        let renamed = listed.iter().find(|e| e.id == totp.id).unwrap();
        assert_eq!(renamed.account, "renamed@example.com");
        assert!(listed.iter().all(|e| e.id != imported_then_deleted.id));
        assert_eq!(reopened.generate_hotp_code(hotp.id).unwrap().code, "287082");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_temp_file_left_by_an_interrupted_write_is_ignored_on_open_and_replaced_by_the_next_write() {
        let dir = unique_temp_dir("atomic-stale-temp");
        let path = dir.join(VAULT_FILE_NAME);
        let key = [0x67u8; 32];

        let saved = open_handle(&path, &key).add_entry(sample_draft()).unwrap();

        // The app was killed after starting a write and before the rename:
        // a partial temporary file sits beside the intact vault.
        std::fs::write(temp_path_for(&path), b"{\"format\":\"ferrum-vault\",\"versi").unwrap();

        // The vault file is the authority; the leftover is not read.
        let handle = open_handle(&path, &key);
        assert_eq!(handle.list_entries().len(), 1);
        assert_eq!(handle.list_entries()[0].id, saved.id);

        // The next write goes through and takes the leftover with it.
        handle.set_favorite(saved.id.clone(), true).unwrap();
        assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);
        assert!(open_handle(&path, &key).list_entries()[0].favorite);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Stands in for "the temporary file cannot be written" (a full disk, a
    /// revoked permission): a directory squatting on the temporary file's
    /// name makes creating that file fail, for any user including root,
    /// until it is removed again.
    struct BlockedWrites {
        squatter: PathBuf,
    }

    impl BlockedWrites {
        fn on(vault_path: &Path) -> Self {
            let squatter = temp_path_for(vault_path);
            std::fs::create_dir(&squatter).unwrap();
            Self { squatter }
        }
    }

    impl Drop for BlockedWrites {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir(&self.squatter);
        }
    }

    #[test]
    fn a_failed_write_leaves_the_previous_file_byte_identical_and_rolls_memory_back() {
        let dir = unique_temp_dir("atomic-failure");
        let path = dir.join(VAULT_FILE_NAME);
        let key = [0x68u8; 32];

        let handle = open_handle(&path, &key);
        let totp = handle.add_entry(sample_draft()).unwrap();
        let hotp = handle.add_entry(rfc4226_hotp_draft()).unwrap();
        assert_eq!(handle.generate_hotp_code(hotp.id.clone()).unwrap().code, "755224");

        let file_before = std::fs::read(&path).unwrap();
        let entries_before = handle.list_entries();
        assert_eq!(entries_before.len(), 2);

        let assert_nothing_changed = |what: &str| {
            assert_eq!(
                std::fs::read(&path).unwrap(),
                file_before,
                "{what}: the vault file must be byte-identical after a failed write"
            );
            assert_eq!(
                handle.list_entries(),
                entries_before,
                "{what}: the in-memory vault must be rolled back after a failed write"
            );
        };
        let assert_io_error = |what: &str, err: FfiVaultError| {
            assert!(matches!(err, FfiVaultError::Io(_)), "{what}: expected an I/O error, got {err:?}");
        };

        {
            let _blocked = BlockedWrites::on(&path);

            let mut another = sample_draft();
            another.account = "never-saved@example.com".to_string();
            assert_io_error("add_entry", handle.add_entry(another).unwrap_err());
            assert_nothing_changed("add_entry");

            assert_io_error(
                "update_entry",
                handle
                    .update_entry(totp.id.clone(), None, "changed@example.com".to_string(), Some("n".to_string()))
                    .unwrap_err(),
            );
            assert_nothing_changed("update_entry");

            assert_io_error("set_favorite", handle.set_favorite(totp.id.clone(), true).unwrap_err());
            assert_nothing_changed("set_favorite");

            assert_io_error("reorder", handle.reorder(vec![hotp.id.clone(), totp.id.clone()]).unwrap_err());
            assert_nothing_changed("reorder");

            assert_io_error("delete_entry", handle.delete_entry(totp.id.clone()).unwrap_err());
            assert_nothing_changed("delete_entry");

            assert_io_error("generate_hotp_code", handle.generate_hotp_code(hotp.id.clone()).unwrap_err());
            assert_nothing_changed("generate_hotp_code");

            assert_io_error(
                "import_plain_otpauth_list",
                handle
                    .import_plain_otpauth_list(std::fs::read_to_string(PLAIN_LIST_FIXTURE).unwrap())
                    .unwrap_err(),
            );
            assert_nothing_changed("import_plain_otpauth_list");

            assert_io_error(
                "import_aegis",
                handle.import_aegis(std::fs::read_to_string(AEGIS_FIXTURE).unwrap()).unwrap_err(),
            );
            assert_nothing_changed("import_aegis");
        }

        // A fresh handle sees the same thing the file held before any of
        // the failed attempts.
        assert_eq!(open_handle(&path, &key).list_entries(), entries_before);

        // Once writes work again, so does the handle — and from the state
        // it was rolled back to: the HOTP counter is still 1, so the next
        // code is counter 1's, not counter 2's.
        assert_eq!(handle.generate_hotp_code(hotp.id).unwrap().code, "287082");
        assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_write_into_a_read_only_directory_fails_without_touching_the_vault_file() {
        use std::os::unix::fs::PermissionsExt;

        /// Puts the directory's permissions back even if an assertion
        /// below fails, so the test never leaves an undeletable directory.
        struct ReadOnlyDir<'a>(&'a Path);
        impl Drop for ReadOnlyDir<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
            }
        }

        let dir = unique_temp_dir("atomic-read-only-dir");
        let path = dir.join(VAULT_FILE_NAME);
        let key = [0x69u8; 32];

        let handle = open_handle(&path, &key);
        let saved = handle.add_entry(sample_draft()).unwrap();
        let file_before = std::fs::read(&path).unwrap();
        let entries_before = handle.list_entries();

        {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let _restore = ReadOnlyDir(&dir);

            // Permission bits don't bind a privileged user; if a file can
            // still be created here this test can't force the failure, and
            // `a_failed_write_leaves_the_previous_file_byte_identical_...`
            // above covers the same ground without relying on them.
            let probe = dir.join("probe");
            if std::fs::File::create(&probe).is_ok() {
                let _ = std::fs::remove_file(&probe);
            } else {
                let err = handle.set_favorite(saved.id.clone(), true).unwrap_err();
                assert!(matches!(err, FfiVaultError::Io(_)), "expected an I/O error, got {err:?}");

                assert_eq!(std::fs::read(&path).unwrap(), file_before, "the vault file must be byte-identical");
                assert_eq!(handle.list_entries(), entries_before, "the in-memory vault must be rolled back");
                assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);
            }
        }

        // With the directory writable again the same call goes through.
        assert!(handle.set_favorite(saved.id, true).unwrap().favorite);
        assert!(open_handle(&path, &key).list_entries()[0].favorite);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_rename_removes_the_temp_file_and_reports_an_io_error() {
        let dir = unique_temp_dir("atomic-rename-fails");
        // The target is a non-empty directory: the temporary file can be
        // written and synced, but it cannot be renamed over this.
        let target = dir.join(VAULT_FILE_NAME);
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("occupant"), b"x").unwrap();

        let err = write_file_atomically(&target, b"new contents").unwrap_err();
        assert!(matches!(err, FfiVaultError::Io(_)), "expected an I/O error, got {err:?}");

        assert!(!temp_path_for(&target).exists(), "the temporary file must be removed after a failed rename");
        assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);
        assert_eq!(std::fs::read(target.join("occupant")).unwrap(), b"x", "the target must be untouched");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_file_atomically_replaces_the_whole_file_and_leaves_no_temp_file() {
        let dir = unique_temp_dir("atomic-replace");
        let target = dir.join(VAULT_FILE_NAME);

        write_file_atomically(&target, b"first version, the longer of the two").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"first version, the longer of the two");

        // A shorter replacement must not leave a tail of the old contents.
        write_file_atomically(&target, b"second").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"second");
        assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 3. An export never carries the device's vault key ---------------

    const EXPORT_PASSPHRASE: &str = "correct horse battery staple";

    fn wrapped_key_of(export: &[u8]) -> String {
        let file: vault::VaultFile = serde_json::from_slice(export).unwrap();
        assert_eq!(file.slots.len(), 1, "an export carries exactly one slot");
        assert_eq!(file.slots[0].slot_type, "passphrase");
        file.slots[0].fields["wrapped_key"].as_str().unwrap().to_string()
    }

    /// The key an export's payload is encrypted under, recovered the way
    /// anyone holding the file and its passphrase would recover it.
    fn payload_key_of(export: &[u8], passphrase: &str) -> crypto::VaultKey {
        let file: vault::VaultFile = serde_json::from_slice(export).unwrap();
        let slot = file.slots[0].as_passphrase().expect("a well-formed passphrase slot");
        crypto::unwrap_key_from_passphrase(&slot, passphrase).expect("the right passphrase unwraps the slot")
    }

    #[test]
    fn the_device_vault_key_cannot_open_an_export() {
        let dir = unique_temp_dir("export-device-key");
        let path = dir.join(VAULT_FILE_NAME);
        let device_key_bytes = [0x6au8; 32];
        let device_key = crypto::VaultKey::from_bytes(device_key_bytes);

        let handle = open_handle(&path, &device_key_bytes);
        handle.add_entry(sample_draft()).unwrap();

        // Sanity: this really is the key the on-device file is sealed under.
        let at_rest = std::fs::read(&path).unwrap();
        assert_eq!(vault::open_vault(&at_rest, &device_key).unwrap().entries.len(), 1);

        let export = handle.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();

        // Before the fix this returned `Ok`: the export's payload was
        // encrypted under the device key, and its slot wrapped that key.
        assert_eq!(
            vault::open_vault(&export, &device_key),
            Err(vault::VaultError::Tampered),
            "an export must not be encrypted under the device's vault key"
        );
        // The passphrase is the only way in.
        assert_eq!(vault::open_vault_with_passphrase(&export, EXPORT_PASSPHRASE).unwrap().entries.len(), 1);

        // Exporting changes nothing on the device: same file, same key.
        assert_eq!(std::fs::read(&path).unwrap(), at_rest);
        assert_eq!(open_handle(&path, &device_key_bytes).list_entries().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_exports_of_the_same_vault_have_different_wrapped_keys_and_share_no_payload_key() {
        let path = unique_temp_path("export-two-keys");
        let device_key_bytes = [0x6bu8; 32];
        let device_key = crypto::VaultKey::from_bytes(device_key_bytes);

        let handle = open_handle(&path, &device_key_bytes);
        handle.add_entry(sample_draft()).unwrap();

        // Same vault, same entries, same passphrase, back to back.
        let first = handle.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();
        let second = handle.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();

        assert_ne!(wrapped_key_of(&first), wrapped_key_of(&second));

        // Different wrapped bytes alone would not prove different keys (a
        // fresh salt and nonce change them anyway), so unwrap both.
        let first_key = payload_key_of(&first, EXPORT_PASSPHRASE);
        let second_key = payload_key_of(&second, EXPORT_PASSPHRASE);
        assert!(first_key != second_key, "two exports must not share a payload key");
        assert!(first_key != device_key, "an export's key must not be the device's vault key");
        assert!(second_key != device_key, "an export's key must not be the device's vault key");

        // Each key opens its own export and nothing else: cracking one
        // export's passphrase yields neither the other export nor the
        // on-device vault.
        assert_eq!(vault::open_vault(&first, &first_key).unwrap().entries.len(), 1);
        assert_eq!(vault::open_vault(&second, &second_key).unwrap().entries.len(), 1);
        assert_eq!(vault::open_vault(&first, &second_key), Err(vault::VaultError::Tampered));
        assert_eq!(vault::open_vault(&second, &first_key), Err(vault::VaultError::Tampered));
        let at_rest = std::fs::read(&path).unwrap();
        assert_eq!(vault::open_vault(&at_rest, &first_key), Err(vault::VaultError::Tampered));
        assert_eq!(vault::open_vault(&at_rest, &second_key), Err(vault::VaultError::Tampered));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_does_not_hold_the_handle_lock_while_deriving_the_key() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let path = unique_temp_path("export-lock");
        let handle = open_handle(&path, &[0x6cu8; 32]);
        let saved = handle.add_entry(sample_draft()).unwrap();

        let finished = Arc::new(AtomicBool::new(false));
        let exporter = {
            let handle = Arc::clone(&handle);
            let finished = Arc::clone(&finished);
            std::thread::spawn(move || {
                let started = Instant::now();
                let result = handle.export_to_passphrase(EXPORT_PASSPHRASE.to_string());
                let took = started.elapsed();
                finished.store(true, Ordering::SeqCst);
                (result, took)
            })
        };

        // Keep asking for codes — what the code list does every second —
        // for as long as the export runs, and remember the longest any one
        // request took.
        let mut slowest_code = Duration::ZERO;
        let mut codes = 0u32;
        while !finished.load(Ordering::SeqCst) {
            let asked = Instant::now();
            handle.current_code(saved.id.clone()).unwrap();
            slowest_code = slowest_code.max(asked.elapsed());
            codes += 1;
            std::thread::sleep(Duration::from_millis(1));
        }

        let (result, export_took) = exporter.join().unwrap();
        assert_eq!(vault::open_vault_with_passphrase(&result.unwrap(), EXPORT_PASSPHRASE).unwrap().entries.len(), 1);

        // If the export held the handle's lock across Argon2id, one of
        // those requests would have been stuck behind it for essentially
        // the whole export. Released before the derivation, a request
        // costs microseconds; "less than half the export" leaves a very
        // wide margin for a busy machine in both directions.
        assert!(codes > 1, "the export must have been running while codes were requested");
        assert!(
            slowest_code < export_took / 2,
            "a current_code call took {slowest_code:?} during an export that took {export_took:?} — \
             the export is holding the vault lock while it derives the key"
        );

        let _ = std::fs::remove_file(&path);
    }

    // =====================================================================
    // Second review of 2026-12-11
    // =====================================================================

    // ---- 1. What the app exports as `otpauth://` it reads back unchanged --

    /// Issuer/account pairs that used to come back changed from the app's
    /// own export, or that contain something a link gives a meaning to. The
    /// first seven are the ones the reviews reproduced.
    const AWKWARD_NAMES: &[(Option<&str>, &str)] = &[
        (Some("AT&T"), "alice@example.com"),        // came back as issuer "AT"
        (Some("Disney+"), "bob@example.com"),       // came back as "Disney "
        (Some("Foo: Bar"), "carol"),                // was stored as account "Bar:carol"
        (Some("Acme"), "50%25 off"),                // came back as "50% off"
        (None, "team:alice"),                       // came back as issuer "team", account "alice"
        (Some("X&secret=AAAAAAAAAAAAAAAA"), "eve"), // came back with another secret
        (Some("Rate=100%"), "frank"),
        (Some("Acme"), "dave+tag@example.com"),
        (Some("Acme"), "team:alice"),
        (Some("Acme"), "Acme:alice"),
        (None, "a&digits=8&algorithm=SHA512&period=60"),
        (Some("Ünïcödé — 株式会社"), "ユーザー@例え.jp 🔐"),
        (Some("  padded  "), "  spaced out  "),
        (None, " leading and trailing "),
        (Some("Acme"), "what?#frag/path\\x"),
        (Some("Acme"), "two\nlines"),
        (None, "."),
        (None, ".."),
    ];

    /// A draft for `issuer`/`account` exactly as the Add-by-hand screen
    /// produces one.
    fn typed_draft(issuer: Option<&str>, account: &str, secret_base32: &str) -> FfiEntryDraft {
        crate::validate_manual_entry(
            FfiOtpType::Totp,
            issuer.map(str::to_string),
            account.to_string(),
            secret_base32.to_string(),
            FfiAlgorithm::Sha1,
            6,
            Some(30),
            None,
        )
        .unwrap_or_else(|e| panic!("{issuer:?}/{account:?} must be accepted: {e}"))
    }

    #[test]
    fn an_exported_entry_imported_back_into_the_same_vault_is_skipped_as_a_duplicate() {
        for (issuer, account) in AWKWARD_NAMES {
            let path = unique_temp_path("otpauth-roundtrip-one");
            let handle = open_handle(&path, &[0x70u8; 32]);

            // Stored exactly as typed.
            let draft = typed_draft(*issuer, account, "JBSWY3DPEHPK3PXP");
            assert_eq!(draft.issuer.as_deref(), *issuer);
            assert_eq!(draft.account, *account);
            let saved = handle.add_entry(draft.clone()).unwrap();
            assert_eq!(saved.issuer.as_deref(), *issuer);
            assert_eq!(saved.account, *account);

            // Show-as-QR: the link reads back as the very same account —
            // issuer, account, secret, algorithm, digits, period.
            let link = handle.entry_otpauth_uri(saved.id.clone()).unwrap();
            assert_eq!(crate::parse_otpauth(link.clone()), Ok(draft), "{link}");

            // The plain-text export of this one-entry vault is that link…
            let exported = handle.export_otpauth_list();
            assert_eq!(exported, link);
            assert_eq!(exported.lines().count(), 1, "one line per entry: {exported:?}");

            // …and importing it straight back adds nothing: the app
            // recognises its own account. Before the fix every changed
            // name came back as a second account ("added: 1").
            let result = handle.import_plain_otpauth_list(exported).unwrap();
            assert_eq!(
                result.report,
                FfiMergeReport { added: 0, updated: 0, skipped: 1 },
                "issuer {issuer:?}, account {account:?}"
            );
            assert!(result.bad_lines.is_empty(), "issuer {issuer:?}, account {account:?}");
            assert_eq!(handle.list_entries(), vec![saved]);

            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn a_whole_vault_exported_as_an_otpauth_list_is_the_same_vault_when_imported() {
        let path = unique_temp_path("otpauth-roundtrip-all");
        let handle = open_handle(&path, &[0x71u8; 32]);

        // Every awkward name, each with its own secret, plus an HOTP entry
        // and one with non-default parameters.
        for (index, (issuer, account)) in AWKWARD_NAMES.iter().enumerate() {
            let secret = uri::encode_base32_secret(&[index as u8 + 1; 10]);
            handle.add_entry(typed_draft(*issuer, account, &secret)).unwrap();
        }
        let mut hotp = rfc4226_hotp_draft();
        hotp.issuer = Some("Counter & Co".to_string());
        hotp.account = "hotp:user".to_string();
        hotp.counter = Some(41);
        handle.add_entry(hotp).unwrap();
        let mut strong = sample_draft();
        strong.issuer = Some("SHA-512 / 8".to_string());
        strong.account = "strong=yes".to_string();
        strong.algorithm = FfiAlgorithm::Sha512;
        strong.digits = 8;
        strong.period_secs = Some(60);
        handle.add_entry(strong).unwrap();

        let stored = handle.list_entries();
        let total = stored.len() as u32;
        assert_eq!(total as usize, AWKWARD_NAMES.len() + 2);

        let exported = handle.export_otpauth_list();
        assert_eq!(exported.lines().count(), stored.len());

        // Into the vault it came from: every line is an account it has.
        let again = handle.import_plain_otpauth_list(exported.clone()).unwrap();
        assert_eq!(again.report, FfiMergeReport { added: 0, updated: 0, skipped: total });
        assert!(again.bad_lines.is_empty());
        assert_eq!(handle.list_entries(), stored);

        // Into an empty vault: every line is an account, and they are the
        // same accounts — same names, same parameters, and (since the
        // export of that vault is the same text) the same secrets.
        let fresh_path = unique_temp_path("otpauth-roundtrip-all-fresh");
        let fresh = open_handle(&fresh_path, &[0x72u8; 32]);
        let first = fresh.import_plain_otpauth_list(exported.clone()).unwrap();
        assert_eq!(first.report, FfiMergeReport { added: total, updated: 0, skipped: 0 });
        assert!(first.bad_lines.is_empty());

        let what_matters = |e: &FfiEntry| {
            (e.otp_type, e.issuer.clone(), e.account.clone(), e.algorithm, e.digits, e.period_secs, e.counter)
        };
        assert_eq!(
            fresh.list_entries().iter().map(what_matters).collect::<Vec<_>>(),
            stored.iter().map(what_matters).collect::<Vec<_>>()
        );
        assert_eq!(fresh.export_otpauth_list(), exported);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&fresh_path);
    }

    #[test]
    fn a_link_that_names_its_secret_twice_is_a_bad_line_not_an_account() {
        let path = unique_temp_path("otpauth-duplicate-secret");
        let handle = open_handle(&path, &[0x73u8; 32]);

        let text = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&secret=KRSXG5CTMVRXEZLU\n\
                    otpauth://totp/Example:bob?secret=JBSWY3DPEHPK3PXP";
        let result = handle.import_plain_otpauth_list(text.to_string()).unwrap();

        assert_eq!(result.report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(result.bad_lines.len(), 1);
        assert_eq!(result.bad_lines[0].line_number, 1);
        assert_eq!(
            result.bad_lines[0].reason,
            "not a valid URI: the \"secret\" parameter appears more than once",
            "the reason names the parameter and neither secret"
        );
        assert_eq!(handle.list_entries().len(), 1);
        assert_eq!(handle.list_entries()[0].account, "bob");

        let _ = std::fs::remove_file(&path);
    }

    // ---- 2. Limits on what an import will read ----------------------------

    const MIB_8: usize = 8 * 1024 * 1024;

    fn too_large() -> String {
        "the import is larger than the 8 MiB limit".to_string()
    }

    fn too_many_accounts() -> String {
        "the import holds more than the limit of 5,000 accounts".to_string()
    }

    /// `count` distinct accounts as a plain `otpauth://` list.
    fn plain_list_of(count: usize) -> String {
        (0..count)
            .map(|i| format!("otpauth://totp/Example:user{i}@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// A vault with one account in it, and what its file and its list look
    /// like — to show afterwards that a refused import changed neither.
    struct UntouchedVault {
        dir: PathBuf,
        path: PathBuf,
        handle: std::sync::Arc<VaultHandle>,
        file_before: Vec<u8>,
        entries_before: Vec<FfiEntry>,
    }

    impl UntouchedVault {
        fn new(name: &str) -> Self {
            let dir = unique_temp_dir(name);
            let path = dir.join(VAULT_FILE_NAME);
            let handle = open_handle(&path, &[0x74u8; 32]);
            handle.add_entry(sample_draft()).unwrap();
            let file_before = std::fs::read(&path).unwrap();
            let entries_before = handle.list_entries();
            Self { dir, path, handle, file_before, entries_before }
        }

        fn assert_untouched(&self, what: &str) {
            assert_eq!(std::fs::read(&self.path).unwrap(), self.file_before, "{what}: the vault file changed");
            assert_eq!(self.handle.list_entries(), self.entries_before, "{what}: the vault in memory changed");
            assert_eq!(file_names_in(&self.dir), vec![VAULT_FILE_NAME.to_string()], "{what}: a file was left behind");
        }
    }

    impl Drop for UntouchedVault {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn every_import_refuses_more_than_8_mib_with_a_fixed_error_and_changes_nothing() {
        let vault = UntouchedVault::new("limit-size");
        let handle = &vault.handle;

        // One byte over, of nothing any parser could read: if the size were
        // not checked first, each of these would be a *parse* error (or, for
        // the lists, one bad line and a successful import).
        let text = "x".repeat(MIB_8 + 1);
        let bytes = text.clone().into_bytes();

        assert_eq!(
            handle.import_ferrumvault(bytes, "correct horse battery staple".to_string()).unwrap_err(),
            FfiVaultError::Malformed(too_large())
        );
        vault.assert_untouched("import_ferrumvault");

        assert_eq!(
            handle.import_plain_otpauth_list(text.clone()).unwrap_err(),
            FfiVaultError::Malformed(too_large())
        );
        vault.assert_untouched("import_plain_otpauth_list");

        assert_eq!(handle.import_ente(text.clone()).unwrap_err(), FfiVaultError::Malformed(too_large()));
        vault.assert_untouched("import_ente");

        assert_eq!(
            handle.import_google_migration(text.clone()).unwrap_err(),
            FfiVaultError::MigrationMalformed(too_large())
        );
        vault.assert_untouched("import_google_migration");

        assert_eq!(handle.import_cxf(text.clone()).unwrap_err(), FfiVaultError::CxfMalformed(too_large()));
        vault.assert_untouched("import_cxf");

        assert_eq!(handle.import_aegis(text.clone()).unwrap_err(), FfiVaultError::AegisMalformed(too_large()));
        vault.assert_untouched("import_aegis");

        assert_eq!(handle.import_twofas(text.clone()).unwrap_err(), FfiVaultError::TwoFasMalformed(too_large()));
        vault.assert_untouched("import_twofas");

        assert_eq!(handle.import_proton(text).unwrap_err(), FfiVaultError::ProtonMalformed(too_large()));
        vault.assert_untouched("import_proton");
    }

    #[test]
    fn an_import_of_exactly_8_mib_is_read() {
        let vault = UntouchedVault::new("limit-size-at");

        // A two-account list, padded to the byte with a blank line.
        let mut text = plain_list_of(2);
        text.push('\n');
        text.push_str(&" ".repeat(MIB_8 - text.len()));
        assert_eq!(text.len(), MIB_8);

        let result = vault.handle.import_plain_otpauth_list(text).unwrap();
        assert_eq!(result.report, FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert!(result.bad_lines.is_empty());
        assert_eq!(vault.handle.list_entries().len(), 3);
    }

    #[test]
    fn a_plain_list_of_exactly_5000_accounts_imports_and_one_of_5001_is_refused_before_merging() {
        let vault = UntouchedVault::new("limit-count");
        let handle = &vault.handle;

        // One over: refused whole. Nothing is merged — not even the first
        // 5,000 — and nothing is written.
        assert_eq!(
            handle.import_plain_otpauth_list(plain_list_of(5_001)).unwrap_err(),
            FfiVaultError::Malformed(too_many_accounts())
        );
        vault.assert_untouched("5,001 accounts");
        assert_eq!(handle.import_ente(plain_list_of(5_001)).unwrap_err(), FfiVaultError::Malformed(too_many_accounts()));
        vault.assert_untouched("5,001 accounts (Ente)");

        // The list the review measured: 20,000 lines, 3.1 s under the
        // vault's lock. It is turned away at line 5,001.
        assert_eq!(
            handle.import_plain_otpauth_list(plain_list_of(20_000)).unwrap_err(),
            FfiVaultError::Malformed(too_many_accounts())
        );
        vault.assert_untouched("20,000 accounts");

        // Exactly at the limit: all of them, on top of the one already
        // there.
        let result = handle.import_plain_otpauth_list(plain_list_of(5_000)).unwrap();
        assert_eq!(result.report, FfiMergeReport { added: 5_000, updated: 0, skipped: 0 });
        assert_eq!(handle.list_entries().len(), 5_001);
        // And what was saved reopens with all of them.
        assert_eq!(open_handle(&vault.path, &[0x74u8; 32]).list_entries().len(), 5_001);
    }

    #[test]
    fn a_plain_list_with_more_than_5000_bad_lines_is_refused() {
        let vault = UntouchedVault::new("limit-bad-lines");
        let lines = |count: usize| vec!["not a link"; count].join("\n");

        assert_eq!(
            vault.handle.import_plain_otpauth_list(lines(5_001)).unwrap_err(),
            FfiVaultError::Malformed("the import holds more than 5,000 lines or records that could not be used".to_string())
        );
        vault.assert_untouched("5,001 bad lines");

        let result = vault.handle.import_plain_otpauth_list(lines(5_000)).unwrap();
        assert_eq!(result.report, FfiMergeReport { added: 0, updated: 0, skipped: 0 });
        assert_eq!(result.bad_lines.len(), 5_000);
    }

    #[test]
    fn a_third_party_file_with_5001_accounts_is_refused_through_its_own_error() {
        let vault = UntouchedVault::new("limit-count-third-party");
        let handle = &vault.handle;

        let services: Vec<serde_json::Value> = (0..5_001)
            .map(|i| {
                serde_json::json!({
                    "name": "Example", "secret": "JBSWY3DPEHPK3PXP",
                    "otp": { "tokenType": "TOTP", "source": "Manual", "account": format!("user{i}@example.com") }
                })
            })
            .collect();
        let twofas = serde_json::json!({ "services": services, "schemaVersion": 4 }).to_string();
        assert_eq!(handle.import_twofas(twofas).unwrap_err(), FfiVaultError::TwoFasMalformed(too_many_accounts()));
        vault.assert_untouched("import_twofas");

        let entries: Vec<serde_json::Value> = (0..5_001)
            .map(|i| {
                serde_json::json!({
                    "type": "totp", "name": format!("user{i}@example.com"), "issuer": "Example",
                    "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "period": 30 }
                })
            })
            .collect();
        let aegis = serde_json::json!({
            "version": 1, "header": { "slots": null, "params": null }, "db": { "version": 3, "entries": entries }
        })
        .to_string();
        assert_eq!(handle.import_aegis(aegis).unwrap_err(), FfiVaultError::AegisMalformed(too_many_accounts()));
        vault.assert_untouched("import_aegis");
    }

    /// A `.ferrumvault` file whose one passphrase slot claims the given
    /// Argon2id parameters, over an all-zero salt, wrapped key, nonce and
    /// payload — the review's 419-byte file. It needs no secret to build.
    fn export_claiming(m_kib: u64, t: u64, p: u64) -> Vec<u8> {
        serde_json::json!({
            "format": "ferrum-vault",
            "version": 1,
            "vault_id": Uuid::new_v4().to_string(),
            "slots": [{
                "type": "passphrase", "kdf": "argon2id", "m_kib": m_kib, "t": t, "p": p,
                "salt": "AAAAAAAAAAAAAAAAAAAAAA==",        // 16 zero bytes
                "wrapped_key": "A".repeat(96),             // 72 zero bytes
            }],
            "cipher": "xchacha20-poly1305",
            "nonce": "A".repeat(32),                       // 24 zero bytes
            "payload": "A".repeat(24),
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_ferrumvault_file_asking_for_oversized_argon2id_parameters_is_refused_without_deriving_a_key() {
        use std::time::{Duration, Instant};

        let vault = UntouchedVault::new("limit-kdf");
        let refused = FfiVaultError::Kdf(vault::IMPORT_KDF_PARAMS_REFUSED.to_string());

        let started = Instant::now();
        for (m_kib, t, p) in [
            (1_048_576, 3, 4), // the review's file: 1.07 GB
            (2_097_152, 3, 4), // 2.15 GB
            (65_536, 300, 4),  // 12.7 s
            (262_145, 3, 4),   // one past each ceiling
            (65_536, 11, 4),
            (65_536, 3, 17),
            (0, 3, 4),
            (65_536, 0, 4),
            (65_536, 3, 0),
        ] {
            let file = export_claiming(m_kib, t, p);
            assert!(file.len() < 1024);
            // The code path: this error is only raised by the parameter
            // check. Had a key been derived, the all-zero wrapped key would
            // have failed to open — `WrongPassphrase`.
            assert_eq!(
                vault.handle.import_ferrumvault(file, "whatever the user types".to_string()).unwrap_err(),
                refused,
                "m_kib={m_kib} t={t} p={p}"
            );
        }
        // And the time: nine refusals in less than one derivation takes.
        let took = started.elapsed();
        assert!(took < Duration::from_secs(1), "refusing took {took:?} — was a key derived?");
        vault.assert_untouched("oversized Argon2id parameters");

        // Inside the limits the same file gets as far as the passphrase.
        assert_eq!(
            vault.handle.import_ferrumvault(export_claiming(8, 1, 1), "whatever the user types".to_string()).unwrap_err(),
            FfiVaultError::WrongPassphrase
        );
        vault.assert_untouched("a wrong passphrase");
    }

    #[test]
    fn a_ferrumvault_file_holding_5001_accounts_is_refused_before_merging() {
        // Written by something other than this build's export (which would
        // not write it — see the next test): 5,001 live entries.
        let entries: Vec<serde_json::Value> =
            (0..5_001).map(|i| live_entry_json(Uuid::new_v4(), &format!("user{i}@example.com"), "JBSWY3DPEHPK3PXP")).collect();
        let export = foreign_export(EXPORT_PASSPHRASE, &serde_json::json!({ "schema": 1, "entries": entries }));

        let vault = UntouchedVault::new("limit-ferrumvault-count");
        assert_eq!(
            vault.handle.import_ferrumvault(export, EXPORT_PASSPHRASE.to_string()).unwrap_err(),
            FfiVaultError::Malformed(too_many_accounts())
        );
        vault.assert_untouched("5,001 entries");
    }

    #[test]
    fn a_vault_with_more_accounts_than_an_import_accepts_is_not_exported_and_one_at_the_limit_is() {
        // The gap this closes: this build used to write a backup of such a
        // vault without complaint, and the import of that backup then
        // refused it — on the day it was needed.
        let source_path = unique_temp_path("limit-export-count-source");
        let source = open_handle(&source_path, &[0x75u8; 32]);
        source.import_plain_otpauth_list(plain_list_of(5_000)).unwrap();
        let mut one_more = sample_draft();
        one_more.account = "one-more@example.com".to_string();
        let one_more = source.add_entry(one_more).unwrap();
        assert_eq!(source.list_entries().len(), 5_001);

        assert_eq!(
            source.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap_err(),
            FfiVaultError::Malformed(vault::EXPORT_TOO_MANY_ENTRIES.to_string())
        );
        // The other exports are not backups to be imported whole, and still
        // work.
        assert_eq!(source.export_otpauth_list().lines().count(), 5_001);

        // One account fewer — deleted, so there is now a tombstone as well,
        // which is not exported and does not count — and the backup is
        // written, and another vault takes all of it.
        source.delete_entry(one_more.id).unwrap();
        let export = source.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();
        assert!(export.len() <= MIB_8);

        let target_path = unique_temp_path("limit-export-count-target");
        let target = open_handle(&target_path, &[0x79u8; 32]);
        let report = target.import_ferrumvault(export, EXPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(report, FfiMergeReport { added: 5_000, updated: 0, skipped: 0 });

        let _ = std::fs::remove_file(&source_path);
        let _ = std::fs::remove_file(&target_path);
    }

    // ---- 3. Only "not found" means there is no vault yet --------------------

    /// Asserts that opening `path` fails as an I/O error whose text carries
    /// nothing of the path.
    fn assert_open_is_an_io_error(path: &Path, what: &str) {
        match VaultHandle::new(path.to_string_lossy().to_string(), vec![0x76u8; 32]) {
            Ok(handle) => panic!(
                "{what}: the vault could not be read, and it was opened as an empty one ({} entries) — \
                 the next save would have replaced the real file",
                handle.list_entries().len()
            ),
            Err(FfiVaultError::Io(text)) => {
                for part in path.components() {
                    let part = part.as_os_str().to_string_lossy();
                    // "/" and the like are not names.
                    if part.len() > 3 {
                        assert!(!text.contains(part.as_ref()), "{what}: the error names the path: {text}");
                    }
                }
            }
            Err(other) => panic!("{what}: expected an I/O error, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_whose_directory_cannot_be_searched_is_an_io_error_not_an_empty_vault() {
        use std::os::unix::fs::PermissionsExt;

        /// Puts the directory's permissions back even if an assertion
        /// below fails, so the test never leaves an undeletable directory.
        struct Restore<'a>(&'a Path);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
            }
        }

        let dir = unique_temp_dir("open-unsearchable");
        let data = dir.join("data");
        std::fs::create_dir(&data).unwrap();
        let path = data.join(VAULT_FILE_NAME);
        let key = [0x76u8; 32];

        // A real vault with two accounts in it.
        {
            let handle = open_handle(&path, &key);
            handle.add_entry(sample_draft()).unwrap();
            handle.add_entry(rfc4226_hotp_draft()).unwrap();
        }
        let file_before = std::fs::read(&path).unwrap();

        {
            // For the length of one call the file cannot be reached — not
            // gone, just not readable right now.
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o000)).unwrap();
            let _restore = Restore(&data);

            if std::fs::metadata(&path).is_ok() {
                // Permission bits do not bind this user (root): the failure
                // cannot be staged this way. The two tests below make the
                // same point without relying on permissions.
                eprintln!("skipped: this user can search a directory with mode 000");
            } else {
                // This returned `Ok` — an empty vault — before the fix.
                assert_open_is_an_io_error(&path, "an unsearchable directory");
            }
        }

        // The failure has passed; the vault is exactly as it was.
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert_eq!(open_handle(&path, &key).list_entries().len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_path_that_runs_through_a_file_is_an_io_error_not_a_first_run() {
        // "Not a directory" rather than "not found": the path cannot name a
        // vault at all. `Path::exists()` said "no such file" to this too.
        let dir = unique_temp_dir("open-through-a-file");
        let not_a_directory = dir.join("not-a-directory");
        std::fs::write(&not_a_directory, b"x").unwrap();

        assert_open_is_an_io_error(&not_a_directory.join(VAULT_FILE_NAME), "a path through a regular file");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_cannot_be_resolved_is_an_io_error_not_a_first_run() {
        // A symbolic link that points at itself: resolving it fails with
        // "too many levels of symbolic links", which is not "not found".
        let dir = unique_temp_dir("open-symlink-loop");
        let path = dir.join(VAULT_FILE_NAME);
        std::os::unix::fs::symlink(&path, &path).unwrap();

        assert_open_is_an_io_error(&path, "a symbolic link loop");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_is_not_there_is_still_a_first_run() {
        // The one case that does mean "no vault yet" — including when the
        // directory it will live in has not been created.
        let dir = unique_temp_dir("open-not-found");
        for path in [dir.join(VAULT_FILE_NAME), dir.join("not-created-yet").join(VAULT_FILE_NAME)] {
            let handle = open_handle(&path, &[0x77u8; 32]);
            assert!(handle.list_entries().is_empty());
            assert!(!path.exists(), "opening must not create anything");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_is_there_but_is_not_a_vault_is_an_error_not_a_first_run() {
        // Unchanged by the fix, pinned beside it: an empty or damaged file
        // where the vault should be is never treated as "no vault yet"
        // either, so it is never silently overwritten.
        let dir = unique_temp_dir("open-not-a-vault");
        let path = dir.join(VAULT_FILE_NAME);
        for contents in [&b""[..], &b"{\"format\":\"ferrum-vault\",\"versi"[..]] {
            std::fs::write(&path, contents).unwrap();
            match VaultHandle::new(path.to_string_lossy().to_string(), vec![0x78u8; 32]) {
                Ok(_) => panic!("a damaged vault file must not open as an empty vault"),
                Err(e) => assert!(matches!(e, FfiVaultError::Malformed(_)), "{e:?}"),
            }
            assert_eq!(std::fs::read(&path).unwrap(), contents, "and it is left as it was");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // =====================================================================
    // Format decisions of 2026-12-11: unknown fields, tombstones, NFC
    // =====================================================================

    // ---- An independent writer and reader of the vault format --------------
    //
    // Built from `FORMAT.md` alone (§2, §4a, §5a), not from the `vault`
    // crate's writer. The tests below need files this build would never
    // write — a later version's fields, an earlier build's tombstones,
    // another phone's deletions — and need to look at what is really in a
    // file rather than at this build's own reading of it.

    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    /// The associated data of `FORMAT.md` §5a.
    fn spec_aad(vault_id: &Uuid, slots: &[vault::Slot]) -> Vec<u8> {
        format!(
            r#"{{"format":"ferrum-vault","version":1,"vault_id":"{vault_id}","slots":{},"cipher":"xchacha20-poly1305"}}"#,
            serde_json::to_string(slots).unwrap()
        )
        .into_bytes()
    }

    /// A vault file with `payload` as its payload document, encrypted under
    /// `key`, with `slots` and with `top_level` as extra top-level keys.
    fn foreign_file(
        key: &[u8; 32],
        slots: Vec<vault::Slot>,
        payload: &serde_json::Value,
        top_level: &[(&str, serde_json::Value)],
    ) -> Vec<u8> {
        let vault_id = Uuid::new_v4();
        let nonce = crypto::random_nonce();
        let ciphertext =
            crypto::seal(key, &nonce, &spec_aad(&vault_id, &slots), payload.to_string().as_bytes()).unwrap();
        let mut file = serde_json::json!({
            "format": "ferrum-vault",
            "version": 1,
            "vault_id": vault_id.to_string(),
            "slots": slots,
            "cipher": "xchacha20-poly1305",
            "nonce": B64.encode(nonce),
            "payload": B64.encode(ciphertext),
        });
        for (name, value) in top_level {
            file[*name] = value.clone();
        }
        serde_json::to_vec(&file).unwrap()
    }

    fn slot(slot_type: &str, fields: &[(&str, serde_json::Value)]) -> vault::Slot {
        vault::Slot {
            slot_type: slot_type.to_string(),
            fields: fields.iter().map(|(name, value)| (name.to_string(), value.clone())).collect(),
        }
    }

    /// An export per `FORMAT.md` §4a: `payload` under a fresh key, that key
    /// wrapped under `passphrase` in one `passphrase` slot. (Cheap Argon2id
    /// parameters, recorded in the slot — the reader uses what it finds.)
    fn foreign_export(passphrase: &str, payload: &serde_json::Value) -> Vec<u8> {
        let key = crypto::VaultKey::generate();
        let params = crypto::Argon2Params { m_kib: 8, t_cost: 1, p_cost: 1 };
        let wrap = crypto::wrap_key_with_passphrase_params(&key, passphrase, params).unwrap();
        let passphrase_slot = slot(
            "passphrase",
            &[
                ("kdf", serde_json::json!("argon2id")),
                ("m_kib", serde_json::json!(8)),
                ("t", serde_json::json!(1)),
                ("p", serde_json::json!(1)),
                ("salt", serde_json::json!(B64.encode(wrap.salt))),
                ("wrapped_key", serde_json::json!(B64.encode(&wrap.wrapped_key))),
            ],
        );
        foreign_file(key.as_bytes(), vec![passphrase_slot], payload, &[])
    }

    /// The decrypted payload document of `file`, as the text that is really
    /// in it.
    fn payload_text(file: &[u8], key: &[u8; 32]) -> String {
        let raw: serde_json::Value = serde_json::from_slice(file).unwrap();
        let slots: Vec<vault::Slot> = serde_json::from_value(raw["slots"].clone()).unwrap();
        let vault_id = Uuid::parse_str(raw["vault_id"].as_str().unwrap()).unwrap();
        let nonce: [u8; 24] = B64.decode(raw["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
        let ciphertext = B64.decode(raw["payload"].as_str().unwrap()).unwrap();
        let plaintext = crypto::open(key, &nonce, &spec_aad(&vault_id, &slots), &ciphertext)
            .expect("the file must open under this key with the associated data of FORMAT.md §5a");
        String::from_utf8(plaintext).unwrap()
    }

    fn payload_of(file: &[u8], key: &[u8; 32]) -> serde_json::Value {
        serde_json::from_str(&payload_text(file, key)).unwrap()
    }

    fn live_entry_json(id: Uuid, account: &str, secret: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id, "type": "totp", "issuer": "Example", "account": account, "secret": secret,
            "algorithm": "SHA1", "digits": 6, "period": 30, "favorite": false, "sort": 0,
            "created_at": 1_000, "updated_at": 2_000
        })
    }

    // ---- A. Unknown fields are kept at every level --------------------------

    const KEY_A: [u8; 32] = [0x7au8; 32];

    fn device_slot() -> vault::Slot {
        slot("device", &[("device_id", serde_json::json!("7c2f9a")), ("wrapped", serde_json::json!("b3BhcXVl")), ("n", serde_json::json!(3))])
    }

    /// An on-device vault as a later version might leave it: an unknown
    /// top-level field, a slot of an unknown type, an unknown payload-level
    /// field, and an entry with an unknown field of its own — the file the
    /// 2026-12-11 review reproduced with, in which the first three were
    /// gone after one save.
    fn write_vault_from_a_later_version(path: &Path) -> Uuid {
        let id = Uuid::new_v4();
        let mut entry = live_entry_json(id, "alice@example.com", "JBSWY3DPEHPK3PXP");
        entry["future_entry_field"] = serde_json::json!({ "icon": "bank", "n": 42 });
        let payload = serde_json::json!({
            "schema": 1,
            "entries": [entry],
            "future_payload_field": "keep me",
            "groups": [{ "id": 1, "name": "Work" }],
        });
        let file = foreign_file(
            &KEY_A,
            vec![device_slot()],
            &payload,
            &[("future_top_level", serde_json::json!({ "a": 1, "list": [1, "two", null] })), ("sync_hint", serde_json::json!("phase-3"))],
        );
        std::fs::write(path, file).unwrap();
        id
    }

    /// Everything a later version left in the file is still in it —
    /// checked on the bytes on disk.
    fn assert_the_later_versions_fields_are_all_still_in_the_file(path: &Path, entry_id: Uuid, after: &str) {
        let bytes = std::fs::read(path).unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(raw["future_top_level"], serde_json::json!({ "a": 1, "list": [1, "two", null] }), "after {after}");
        assert_eq!(raw["sync_hint"], "phase-3", "after {after}");
        assert_eq!(raw["slots"], serde_json::to_value(vec![device_slot()]).unwrap(), "after {after}");

        let payload = payload_of(&bytes, &KEY_A);
        assert_eq!(payload["future_payload_field"], "keep me", "after {after}");
        assert_eq!(payload["groups"], serde_json::json!([{ "id": 1, "name": "Work" }]), "after {after}");
        let entry = payload["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == entry_id.to_string())
            .unwrap_or_else(|| panic!("the entry is still in the file after {after}"));
        assert_eq!(entry["future_entry_field"], serde_json::json!({ "icon": "bank", "n": 42 }), "after {after}");
    }

    #[test]
    fn what_a_later_version_left_in_the_vault_survives_every_kind_of_save() {
        let dir = unique_temp_dir("carried-every-save");
        let path = dir.join(VAULT_FILE_NAME);
        let id = write_vault_from_a_later_version(&path);
        let entry_id = id.to_string();

        let handle = open_handle(&path, &KEY_A);
        assert_eq!(handle.list_entries().len(), 1);
        assert_eq!(handle.current_code(entry_id.clone()).unwrap().code.len(), 6, "it is an ordinary, working vault");

        // Every operation that writes the file, each checked on the bytes.
        handle.set_favorite(entry_id.clone(), true).unwrap();
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "set_favorite");

        handle.update_entry(entry_id.clone(), Some("Renamed".to_string()), "alice@example.com".to_string(), None).unwrap();
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "update_entry");

        let added = handle.add_entry(sample_draft()).unwrap();
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "add_entry");

        let hotp = handle.add_entry(rfc4226_hotp_draft()).unwrap();
        handle.generate_hotp_code(hotp.id.clone()).unwrap();
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "generate_hotp_code");

        handle.reorder(vec![hotp.id.clone(), entry_id.clone(), added.id.clone()]).unwrap();
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "reorder");

        handle.delete_entry(added.id).unwrap();
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "delete_entry");

        handle.import_plain_otpauth_list(std::fs::read_to_string(PLAIN_LIST_FIXTURE).unwrap()).unwrap();
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "import_plain_otpauth_list");

        handle.import_aegis(std::fs::read_to_string(AEGIS_FIXTURE).unwrap()).unwrap();
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "import_aegis");

        // A new session on the same file, and another save.
        drop(handle);
        let reopened = open_handle(&path, &KEY_A);
        reopened.set_favorite(entry_id, false).unwrap();
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "a reopen and another save");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn importing_someone_elses_backup_brings_in_its_entries_and_leaves_this_vaults_unknown_fields_alone() {
        let dir = unique_temp_dir("carried-import");
        let path = dir.join(VAULT_FILE_NAME);
        let id = write_vault_from_a_later_version(&path);
        let handle = open_handle(&path, &KEY_A);

        // The backup has unknown fields of its own, at every level.
        let their_id = Uuid::new_v4();
        let mut their_entry = live_entry_json(their_id, "carol@example.com", "KRSXG5CTMVRXEZLU");
        their_entry["future_entry_field"] = serde_json::json!("travels with the entry");
        let their_backup = foreign_export(
            EXPORT_PASSPHRASE,
            &serde_json::json!({
                "schema": 1,
                "entries": [their_entry],
                "groups": [{ "id": 9, "name": "Theirs" }],
                "their_payload_field": true,
            }),
        );

        let report = handle.import_ferrumvault(their_backup, EXPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });

        // This vault's own fields: exactly as they were.
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "import_ferrumvault");
        // Theirs: the entry came with its own unknown field; nothing else
        // of their file did.
        let bytes = std::fs::read(&path).unwrap();
        let payload = payload_of(&bytes, &KEY_A);
        assert!(payload.get("their_payload_field").is_none());
        let imported = payload["entries"].as_array().unwrap().iter().find(|e| e["id"] == their_id.to_string()).unwrap();
        assert_eq!(imported["future_entry_field"], "travels with the entry");
        let raw: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(raw["slots"].as_array().unwrap().len(), 1, "their passphrase slot is not this vault's");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_export_takes_the_payload_level_fields_along_and_leaves_the_device_files_own_behind() {
        let dir = unique_temp_dir("carried-export");
        let path = dir.join(VAULT_FILE_NAME);
        let id = write_vault_from_a_later_version(&path);
        let handle = open_handle(&path, &KEY_A);

        let export = handle.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();

        // The file: the seven keys of FORMAT.md §2 and nothing beside them;
        // one slot, the passphrase one.
        let raw: serde_json::Value = serde_json::from_slice(&export).unwrap();
        let mut keys: Vec<&str> = raw.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["cipher", "format", "nonce", "payload", "slots", "vault_id", "version"]);
        assert_eq!(raw["slots"].as_array().unwrap().len(), 1);
        assert_eq!(raw["slots"][0]["type"], "passphrase");

        // The payload: the entry with its unknown field, and the
        // payload-level fields.
        let export_key = payload_key_of(&export, EXPORT_PASSPHRASE);
        let payload = payload_of(&export, export_key.as_bytes());
        assert_eq!(payload["future_payload_field"], "keep me");
        assert_eq!(payload["groups"], serde_json::json!([{ "id": 1, "name": "Work" }]));
        assert_eq!(payload["entries"][0]["id"], id.to_string());
        assert_eq!(payload["entries"][0]["future_entry_field"], serde_json::json!({ "icon": "bank", "n": 42 }));

        // And exporting changed nothing on the device.
        assert_the_later_versions_fields_are_all_still_in_the_file(&path, id, "export_to_passphrase");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- B. A deleted account's marker keeps no seed ------------------------

    const KEY_B: [u8; 32] = [0x7bu8; 32];
    const DELETED_SECRET: &str = "KRSXG5CTMVRXEZLU";

    /// A draft whose every text field is recognisable in a dump of the
    /// payload.
    fn recognisable_draft() -> FfiEntryDraft {
        let mut draft = sample_draft();
        draft.issuer = Some("Deleted-Issuer-Marker".to_string());
        draft.account = "deleted-account-marker@example.com".to_string();
        draft.secret_base32 = DELETED_SECRET.to_string();
        draft
    }

    #[test]
    fn deleting_an_account_leaves_its_id_and_the_time_and_nothing_else_in_memory_or_in_the_file() {
        let dir = unique_temp_dir("tombstone-delete");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &KEY_B);
        let kept = handle.add_entry(sample_draft()).unwrap();
        let gone = handle.add_entry(recognisable_draft()).unwrap();
        handle.update_entry(gone.id.clone(), Some("Deleted-Issuer-Marker".to_string()), "deleted-account-marker@example.com".to_string(), Some("deleted-note-marker".to_string())).unwrap();

        // Before: all of it is in the file.
        let before = payload_text(&std::fs::read(&path).unwrap(), &KEY_B);
        for present in [DELETED_SECRET, "Deleted-Issuer-Marker", "deleted-account-marker", "deleted-note-marker"] {
            assert!(before.contains(present), "precondition: {present:?} is in the file before the delete");
        }

        let deleted_at_earliest = now_unix();
        handle.delete_entry(gone.id.clone()).unwrap();

        // In the file: the marker is two keys, and nothing else of the
        // account is anywhere in the payload.
        let bytes = std::fs::read(&path).unwrap();
        let after = payload_text(&bytes, &KEY_B);
        for trace in [DELETED_SECRET, "Deleted-Issuer-Marker", "deleted-account-marker", "deleted-note-marker"] {
            assert!(!after.contains(trace), "{trace:?} is still in the file after the delete");
        }
        let payload = payload_of(&bytes, &KEY_B);
        let elements = payload["entries"].as_array().unwrap();
        assert_eq!(elements.len(), 2);
        let marker = elements.iter().find(|e| e["id"] == gone.id).expect("the marker carries the id");
        let mut marker_keys: Vec<&str> = marker.as_object().unwrap().keys().map(String::as_str).collect();
        marker_keys.sort_unstable();
        assert_eq!(marker_keys, ["deleted_at", "id"]);
        assert!(marker["deleted_at"].as_i64().unwrap() >= deleted_at_earliest);
        // The account beside it is untouched.
        assert!(after.contains("JBSWY3DPEHPK3PXP") && after.contains("alice@example.com"));

        // In memory: one live entry, one marker; no secret to be found.
        {
            let state = handle.lock();
            assert_eq!(state.contents.entries.len(), 1);
            assert_eq!(state.contents.entries[0].id.to_string(), kept.id);
            assert_eq!(state.contents.tombstones.len(), 1);
            assert_eq!(state.contents.tombstones[0].id.to_string(), gone.id);
            assert!(state.contents.entries.iter().all(|e| e.secret != DELETED_SECRET));
        }

        // And everywhere a live entry would show, it does not.
        assert_eq!(handle.list_entries().len(), 1);
        assert_eq!(handle.current_code(gone.id.clone()).unwrap_err(), FfiVaultError::EntryNotFound);
        assert_eq!(handle.entry_otpauth_uri(gone.id.clone()).unwrap_err(), FfiVaultError::EntryNotFound);
        assert!(!handle.export_otpauth_list().contains(DELETED_SECRET));
        assert!(!String::from_utf8(handle.export_cxf().data).unwrap().contains(DELETED_SECRET));
        assert!(handle.has_changed_since(deleted_at_earliest - 1), "a delete is a change the last backup lacks");

        // A new session reads the same thing.
        drop(handle);
        let reopened = open_handle(&path, &KEY_B);
        assert_eq!(reopened.list_entries().len(), 1);
        assert_eq!(reopened.lock().contents.tombstones.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_delete_alone_is_a_change_the_backup_reminder_sees() {
        // A vault whose entries were all last touched long ago, so that
        // nothing but the delete itself can be "since" the last backup.
        let dir = unique_temp_dir("tombstone-reminder");
        let path = dir.join(VAULT_FILE_NAME);
        let key = crypto::VaultKey::from_bytes(KEY_B);
        std::fs::write(&path, vault::seal_vault(&vault_of(&["alice@example.com", "bob@example.com"]), &key).unwrap())
            .unwrap();
        let handle = open_handle(&path, &KEY_B);

        let last_backup = now_unix() - 60;
        assert!(!handle.has_changed_since(last_backup), "nothing has changed since the last backup");

        handle.delete_entry(handle.list_entries()[0].id.clone()).unwrap();
        assert!(handle.has_changed_since(last_backup), "the account that backup still holds is gone from the vault");
        assert!(!handle.has_changed_since(now_unix() + 60), "and a backup made after the delete is up to date");

        // The same after a relaunch: the marker is what remembers it.
        drop(handle);
        assert!(open_handle(&path, &KEY_B).has_changed_since(last_backup));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_delete_that_cannot_be_saved_leaves_the_account_exactly_where_it_was() {
        let dir = unique_temp_dir("tombstone-delete-fails");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &KEY_B);
        let first = handle.add_entry(sample_draft()).unwrap();
        let second = handle.add_entry(recognisable_draft()).unwrap();
        let third = handle.add_entry(rfc4226_hotp_draft()).unwrap();
        let listed_before = handle.list_entries();
        let file_before = std::fs::read(&path).unwrap();

        {
            let _blocked = BlockedWrites::on(&path);
            assert!(matches!(handle.delete_entry(second.id.clone()).unwrap_err(), FfiVaultError::Io(_)));
        }

        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert_eq!(handle.list_entries(), listed_before);
        {
            let state = handle.lock();
            assert!(state.contents.tombstones.is_empty(), "no marker for a delete that did not happen");
            let order: Vec<String> = state.contents.entries.iter().map(|e| e.id.to_string()).collect();
            assert_eq!(order, vec![first.id, second.id.clone(), third.id], "and it is back in its own place");
        }
        assert_eq!(handle.current_code(second.id).unwrap().code.len(), 6, "its secret is intact");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_export_holds_no_trace_of_a_deleted_account() {
        let path = unique_temp_path("tombstone-export");
        let handle = open_handle(&path, &KEY_B);
        handle.add_entry(sample_draft()).unwrap();
        let gone = handle.add_entry(recognisable_draft()).unwrap();
        handle.delete_entry(gone.id.clone()).unwrap();

        let export = handle.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();
        let export_key = payload_key_of(&export, EXPORT_PASSPHRASE);
        let text = payload_text(&export, export_key.as_bytes());

        // Not its secret (as before 2026-12-11), and not its marker either.
        for trace in [DELETED_SECRET, "Deleted-Issuer-Marker", "deleted-account-marker", gone.id.as_str(), "deleted_at"] {
            assert!(!text.contains(trace), "{trace:?} is in the export");
        }
        let opened = vault::open_vault_with_passphrase(&export, EXPORT_PASSPHRASE).unwrap();
        assert_eq!(opened.entries.len(), 1);
        assert!(opened.tombstones.is_empty());

        let _ = std::fs::remove_file(&path);
    }

    const PRERELEASE_DEVICE_FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vault/tests/fixtures/prerelease_device_vault_with_full_entry_tombstone.ferrumvault"
    );
    const PRERELEASE_EXPORT_FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vault/tests/fixtures/prerelease_export_with_full_entry_tombstone.ferrumvault"
    );
    /// The id of the deleted entry both pre-release fixtures carry in the
    /// old shape — the whole entry, secret `KRSXG5CTMVRXEZLU`, with
    /// `deleted_at` set.
    const PRERELEASE_DELETED_ID: &str = "33333333-3333-3333-3333-333333333333";

    #[test]
    fn a_prerelease_vault_with_a_full_entry_tombstone_opens_and_its_first_save_drops_the_deleted_secret() {
        let dir = unique_temp_dir("tombstone-prerelease");
        let path = dir.join(VAULT_FILE_NAME);
        std::fs::copy(PRERELEASE_DEVICE_FIXTURE, &path).unwrap();
        let key = [0x42u8; 32];

        // The fixture is the old shape: the deleted account's secret is in
        // it.
        let before = payload_text(&std::fs::read(&path).unwrap(), &key);
        assert!(before.contains(DELETED_SECRET) && before.contains("carol@example.com"));

        // It opens, showing the two live accounts and not the deleted one.
        let handle = open_handle(&path, &key);
        let listed = handle.list_entries();
        assert_eq!(listed.iter().map(|e| e.account.as_str()).collect::<Vec<_>>(), ["bob@example.com", "alice@example.com"]);
        assert_eq!(handle.current_code(PRERELEASE_DELETED_ID.to_string()).unwrap_err(), FfiVaultError::EntryNotFound);
        // In memory there is already nothing of it but the marker. (The
        // marker is from 2023, past its 90 days, so opening purged it; what
        // matters here is that no entry holds the secret.)
        assert!(handle.lock().contents.entries.iter().all(|e| e.secret != DELETED_SECRET));

        // The first save of any kind.
        let alice = listed.iter().find(|e| e.account == "alice@example.com").unwrap();
        handle.set_favorite(alice.id.clone(), true).unwrap();

        let after = payload_text(&std::fs::read(&path).unwrap(), &key);
        for trace in [DELETED_SECRET, "carol@example.com", "Deleted Co", "must not outlive", "MARKER-ON-A-TOMBSTONE"] {
            assert!(!after.contains(trace), "{trace:?} survived the first save");
        }
        assert!(after.contains("JBSWY3DPEHPK3PXP"), "the live accounts are still there");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_prerelease_export_with_a_full_entry_tombstone_imports_its_live_accounts_and_none_of_the_deleted_one() {
        let dir = unique_temp_dir("tombstone-prerelease-import");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &KEY_B);

        let report = handle
            .import_ferrumvault(
                std::fs::read(PRERELEASE_EXPORT_FIXTURE).unwrap(),
                "prerelease-fixture-passphrase-do-not-reuse".to_string(),
            )
            .unwrap();

        // Two accounts; the file's tombstone is neither added nor counted.
        assert_eq!(report, FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(handle.list_entries().len(), 2);
        let text = payload_text(&std::fs::read(&path).unwrap(), &KEY_B);
        for trace in [DELETED_SECRET, "carol@example.com", PRERELEASE_DELETED_ID, "deleted_at"] {
            assert!(!text.contains(trace), "{trace:?} came in with the import");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn importing_a_backup_that_still_has_a_deleted_account_brings_it_back_as_a_live_entry() {
        let dir = unique_temp_dir("tombstone-restore");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &KEY_B);
        handle.add_entry(sample_draft()).unwrap();
        let account = handle.add_entry(recognisable_draft()).unwrap();
        let code_before = handle.current_code(account.id.clone()).unwrap();

        // A backup, then the delete — later than the backup, so "the newer
        // one wins" used to make the import below a skip that showed
        // nothing.
        let backup = handle.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();
        handle.delete_entry(account.id.clone()).unwrap();
        assert_eq!(handle.list_entries().len(), 1);
        let after_the_delete = now_unix();

        let report = handle.import_ferrumvault(backup.clone(), EXPORT_PASSPHRASE.to_string()).unwrap();
        // The deleted account is added back; the other one is in the vault
        // already.
        assert_eq!(report, FfiMergeReport { added: 1, updated: 0, skipped: 1 });

        // Live everywhere: the list…
        let listed = handle.list_entries();
        assert_eq!(listed.len(), 2);
        let restored = listed.iter().find(|e| e.id == account.id).expect("the same entry, under its own id");
        assert_eq!(restored.issuer.as_deref(), Some("Deleted-Issuer-Marker"));
        assert_eq!(restored.account, "deleted-account-marker@example.com");
        // …codes (the same secret, so the same code in the same period)…
        let code_after = handle.current_code(account.id.clone()).unwrap();
        assert!(code_after.code == code_before.code || code_after.valid_until != code_before.valid_until);
        // …the exports…
        assert!(handle.entry_otpauth_uri(account.id.clone()).unwrap().contains(DELETED_SECRET));
        assert!(handle.export_otpauth_list().contains(DELETED_SECRET));
        let next_backup = handle.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(vault::open_vault_with_passphrase(&next_backup, EXPORT_PASSPHRASE).unwrap().entries.len(), 2);
        // …duplicate detection…
        assert_eq!(handle.find_duplicate(recognisable_draft()).map(|e| e.id), Some(account.id.clone()));
        // …and the backup reminder: the vault changed when it came back.
        assert!(restored.updated_at >= after_the_delete);
        assert!(handle.has_changed_since(after_the_delete - 1));

        // The marker is gone: the account is not deleted any more, in
        // memory or in the file.
        assert!(handle.lock().contents.tombstones.is_empty());
        let payload = payload_of(&std::fs::read(&path).unwrap(), &KEY_B);
        assert!(payload["entries"].as_array().unwrap().iter().all(|e| e.get("deleted_at").is_none()));

        // Importing the same backup once more is two accounts already here.
        let again = handle.import_ferrumvault(backup, EXPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(again, FfiMergeReport { added: 0, updated: 0, skipped: 2 });

        // And it can be deleted again, like any other.
        handle.delete_entry(account.id).unwrap();
        assert_eq!(handle.list_entries().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_deleted_account_is_never_a_duplicate_so_adding_or_importing_it_again_adds_it() {
        let path = unique_temp_path("tombstone-not-a-duplicate");
        let handle = open_handle(&path, &KEY_B);
        let list = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";

        let first = handle.import_plain_otpauth_list(list.to_string()).unwrap();
        assert_eq!(first.report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        let draft = crate::parse_otpauth(list.to_string()).unwrap();
        assert!(handle.find_duplicate(draft.clone()).is_some(), "while it is there, scanning it again warns");

        handle.delete_entry(handle.list_entries()[0].id.clone()).unwrap();

        // Scanning its QR code again: no warning about an account the user
        // cannot see.
        assert!(handle.find_duplicate(draft.clone()).is_none());
        // Importing the same list again: added. Before 2026-12-11 this was
        // "skipped: 1" and an empty list.
        let again = handle.import_plain_otpauth_list(list.to_string()).unwrap();
        assert_eq!(again.report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(handle.list_entries().len(), 1);
        // And once it is back, it is a duplicate again.
        assert!(handle.find_duplicate(draft.clone()).is_some());

        // The same by hand.
        handle.delete_entry(handle.list_entries()[0].id.clone()).unwrap();
        handle.add_entry(draft).unwrap();
        assert_eq!(handle.list_entries().len(), 1);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_import_never_deletes_or_hides_an_account_that_is_live_here() {
        let dir = unique_temp_dir("tombstone-import-never-deletes");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &KEY_B);
        let alice = handle.add_entry(sample_draft()).unwrap();
        let other = handle.add_entry(recognisable_draft()).unwrap();
        let listed_before = handle.list_entries();

        // A backup from another phone, on which both accounts were deleted
        // — one marked the new way, one the old way (the whole entry with
        // `deleted_at`) — far in the future, so by "the newer one wins"
        // both deletions would beat the live entries here. It also brings
        // one new account, and a marker for something this vault never had.
        let far_future = 4_000_000_000i64;
        let mut old_shape = live_entry_json(Uuid::parse_str(&other.id).unwrap(), "deleted-account-marker@example.com", DELETED_SECRET);
        old_shape["deleted_at"] = serde_json::json!(far_future);
        old_shape["updated_at"] = serde_json::json!(far_future);
        let new_id = Uuid::new_v4();
        let backup = foreign_export(
            EXPORT_PASSPHRASE,
            &serde_json::json!({
                "schema": 1,
                "entries": [
                    { "id": alice.id, "deleted_at": far_future },
                    old_shape,
                    live_entry_json(new_id, "new@example.com", "GEZDGNBVGY3TQOJQ"),
                    { "id": Uuid::new_v4(), "deleted_at": far_future },
                ]
            }),
        );

        let report = handle.import_ferrumvault(backup, EXPORT_PASSPHRASE.to_string()).unwrap();

        // The new account is added. The three tombstones do nothing and are
        // not counted.
        assert_eq!(report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        let listed = handle.list_entries();
        assert_eq!(listed.len(), 3);
        for before in &listed_before {
            assert!(listed.contains(before), "{} is still there, exactly as it was", before.account);
        }
        assert_eq!(handle.current_code(alice.id).unwrap().code.len(), 6);
        // Nor are the file's tombstones kept.
        assert!(handle.lock().contents.tombstones.is_empty());
        assert!(!payload_text(&std::fs::read(&path).unwrap(), &KEY_B).contains("deleted_at"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tombstone_older_than_ninety_days_is_dropped_when_the_vault_is_opened_and_gone_after_the_next_save() {
        let dir = unique_temp_dir("tombstone-purge");
        let path = dir.join(VAULT_FILE_NAME);
        let key = crypto::VaultKey::from_bytes(KEY_B);
        let now = now_unix();
        let day = 24 * 60 * 60;

        let mut contents = vault_of(&["alice@example.com"]);
        let recent = vault::Tombstone { id: Uuid::new_v4(), deleted_at: now - 89 * day };
        let expired = vault::Tombstone { id: Uuid::new_v4(), deleted_at: now - 91 * day };
        contents.tombstones = vec![expired, recent];
        std::fs::write(&path, vault::seal_vault(&contents, &key).unwrap()).unwrap();

        let handle = open_handle(&path, &KEY_B);
        assert_eq!(handle.lock().contents.tombstones, vec![recent], "dropped on open");
        // Opening writes nothing: the file still has both until something
        // is saved.
        assert_eq!(vault::open_vault(&std::fs::read(&path).unwrap(), &key).unwrap().tombstones.len(), 2);

        let id = handle.list_entries()[0].id.clone();
        handle.set_favorite(id, true).unwrap();
        let saved = vault::open_vault(&std::fs::read(&path).unwrap(), &key).unwrap();
        assert_eq!(saved.tombstones, vec![recent]);
        assert!(!payload_text(&std::fs::read(&path).unwrap(), &KEY_B).contains(&expired.id.to_string()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- C. A passphrase is the same passphrase however it was typed -------

    /// Eleven characters on screen ("Crème brûlé"), composed: 11 code
    /// points…
    const ELEVEN_VISIBLE_NFC: &str = "Cr\u{e8}me br\u{fb}l\u{e9}";
    /// …and decomposed: 14 code points, which used to pass the 12-character
    /// minimum.
    const ELEVEN_VISIBLE_NFD: &str = "Cre\u{300}me bru\u{302}le\u{301}";
    /// The same with one more letter: twelve characters on screen.
    const TWELVE_VISIBLE_NFC: &str = "Cr\u{e8}me br\u{fb}l\u{e9}e";
    const TWELVE_VISIBLE_NFD: &str = "Cre\u{300}me bru\u{302}le\u{301}e";

    #[test]
    fn the_export_minimum_counts_the_passphrase_the_way_it_is_derived() {
        let path = unique_temp_path("nfc-minimum");
        let handle = open_handle(&path, &[0x7cu8; 32]);
        handle.add_entry(sample_draft()).unwrap();
        assert_eq!(ELEVEN_VISIBLE_NFC.chars().count(), 11);
        assert_eq!(ELEVEN_VISIBLE_NFD.chars().count(), 14);

        // One passphrase, two spellings: the same answer, with the same
        // count. Before 2026-12-11 the decomposed spelling was accepted.
        for spelling in [ELEVEN_VISIBLE_NFC, ELEVEN_VISIBLE_NFD] {
            assert_eq!(
                handle.export_to_passphrase(spelling.to_string()).unwrap_err(),
                FfiVaultError::PassphraseTooShort { min: 12, got: 11 },
                "{spelling:?}"
            );
            assert_eq!(crate::passphrase_strength(spelling.to_string()), crate::FfiPassphraseStrength::TooShort);
        }

        // One more letter: accepted in both, and rated the same in both.
        for spelling in [TWELVE_VISIBLE_NFC, TWELVE_VISIBLE_NFD] {
            assert!(handle.export_to_passphrase(spelling.to_string()).is_ok(), "{spelling:?}");
        }
        assert_eq!(
            crate::passphrase_strength(TWELVE_VISIBLE_NFC.to_string()),
            crate::passphrase_strength(TWELVE_VISIBLE_NFD.to_string())
        );
        assert_ne!(crate::passphrase_strength(TWELVE_VISIBLE_NFC.to_string()), crate::FfiPassphraseStrength::TooShort);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_backup_made_with_a_passphrase_typed_one_way_imports_with_it_typed_the_other() {
        let source_path = unique_temp_path("nfc-source");
        let source = open_handle(&source_path, &[0x7du8; 32]);
        source.add_entry(sample_draft()).unwrap();

        for (typed_at_export, typed_at_import) in
            [(TWELVE_VISIBLE_NFD, TWELVE_VISIBLE_NFC), (TWELVE_VISIBLE_NFC, TWELVE_VISIBLE_NFD)]
        {
            let backup = source.export_to_passphrase(typed_at_export.to_string()).unwrap();

            let target_path = unique_temp_path("nfc-target");
            let target = open_handle(&target_path, &[0x7eu8; 32]);
            // Before 2026-12-11: `WrongPassphrase`.
            let report = target.import_ferrumvault(backup.clone(), typed_at_import.to_string()).unwrap();
            assert_eq!(report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });

            // A passphrase that really is different is still wrong.
            assert_eq!(
                target.import_ferrumvault(backup, format!("{typed_at_import} ")).unwrap_err(),
                FfiVaultError::WrongPassphrase
            );
            let _ = std::fs::remove_file(&target_path);
        }

        let _ = std::fs::remove_file(&source_path);
    }
}
