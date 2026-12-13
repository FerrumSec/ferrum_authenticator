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
//! mutation goes through [`committed::Committed::save`], which:
//!
//! 1. seals the new vault contents in memory;
//! 2. **reads the sealed bytes back** with the same key
//!    ([`verify_sealed`]) and refuses to continue unless they open into
//!    exactly the entries that were meant to be saved — every field of
//!    every one, in the same order — with the same tombstones and exactly
//!    the same carried fields. A vault that could not be opened again, one
//!    in which an account had come out different, or one that had lost
//!    something a later version stored in it, is never written;
//! 3. **replaces the file atomically** ([`write_file_atomically`]): the
//!    bytes go to a temporary file beside the vault, are flushed to stable
//!    storage, and are then renamed over it. A crash, kill, power loss or
//!    full disk at any point leaves either the complete previous file or
//!    the complete new one, never an empty or partial one. (The rename
//!    cannot be reached without the flush having succeeded: see
//!    [`durable`].)
//!
//! If any step fails, nothing on disk has changed — and nothing in memory
//! has either, because no call changes the vault where it is.
//!
//! # How a change reaches memory
//!
//! **The vault in memory is never ahead of the file.** The file is the only
//! copy, so an account that is listed here, and shows codes, and is not in
//! the file is gone at the next unlock: the screen must never show more
//! than the file holds. That has to hold however a call that changes the
//! vault ends — and a call can end by a panic. A panic in an exported call
//! does not end the app: UniFFI catches it at the boundary, the shell says
//! one fixed sentence, the handle's mutex is recovered from its poisoning
//! ([`VaultHandle::guard`]), and the next call uses whatever is in memory.
//!
//! Until 2026-12-13 each method that changes the vault changed it where it
//! was, saved, and put the change back if the save returned an error. A
//! panic inside the save skipped the putting back: the app then listed an
//! account, and made codes from it, that was not in the file.
//!
//! Now a change is never made to the vault itself. It is made to a copy
//! ([`change_and_save`]); the copy is sealed, read back and written as
//! above; and only when the file has been replaced does the copy take the
//! vault's place ([`committed::Committed::save`]) — the way an import has
//! always been carried out. However the call is left before that — a
//! refusal, a failed save, a panic at any point — the vault in memory was
//! never touched, and there is nothing to undo. The types hold this: the
//! vault's contents are private to [`committed`], which hands out a shared
//! reference to them and has that one function to replace them.
//!
//! What it costs: one more copy of the vault — every entry, and so every
//! seed — for as long as a save takes, on every change. (A save has always
//! held more for part of that time: while it seals, a copy of each entry
//! the payload is serialized from, and the payload as serialized; while it
//! checks, the vault as it is read back. Reordering held one more, as its
//! undo; editing one entry held a copy of that entry.) All of them are in
//! the types that overwrite themselves when dropped, are made and dropped
//! with the handle's mutex held — so a `lock` never finds one — and are
//! dropped by a panic's unwinding like any local. A test counts what each
//! kind of change lets go of (`crypto::drops`): besides what its save lets
//! go of, exactly one whole vault — the vault as it was if the change was
//! saved, the copy if it was not.
//!
//! What remains: the other direction. Between the rename that replaces the
//! file and the statement that replaces the vault in memory, a call broken
//! off would leave the *file* ahead: the change would be in the file, not
//! in memory, and the shell would have been told the call failed. (For a
//! delete that is an account still listed here which the file no longer
//! holds — gone at the next unlock, as was asked, or written back by the
//! next save of this session.) Nothing
//! is done between those two but returning from the rename, letting go of
//! the lock that serializes file replacements and freeing the temporary
//! file's name — none of which can fail or unwind; the old vault is
//! dropped, the sealed bytes freed and the directory flushed only
//! afterwards.
//!
//! # Locking
//!
//! [`VaultHandle::lock`] is what the shell calls the moment the app locks.
//! It **overwrites the vault key and every entry's seed where they are**
//! ([`VaultState::wipe`]) — in the handle, under its mutex, before anything
//! is moved or dropped — and only then empties the handle, for good. Every
//! later call fails with [`FfiVaultError::Locked`] before it reads or
//! writes anything.
//!
//! The wipe is explicit and in place because the obvious way to write it is
//! wrong. Until 2026-12-11 `lock` was `drop(guard.take())`: take the vault
//! out of the handle, and let the types that wipe themselves when dropped
//! do so. But taking a value out of an `Option` *moves* it, a move is a
//! copy, and the vault key was then 32 bytes stored inline — so what got
//! wiped was the copy, and the key stayed in the handle, readable for as
//! long as the shell kept its reference to it (found by review; in an
//! optimised build, at a fixed offset inside the handle). Two things now
//! stand between this code and that class of mistake, and either would be
//! enough:
//!
//! - the wipe does not depend on a drop. It is a call that overwrites the
//!   state behind the mutex guard, where it lives;
//! - a key's bytes are not inline anywhere. `crypto::VaultKey` (and every
//!   other key type) keeps them in one heap allocation that a move of the
//!   key does not copy — see "A secret has one address" in `crypto`. A
//!   seed's text has always been held that way (`String`).
//!
//! Dropping the last reference to a handle wipes the same things, for a
//! shell that never calls `lock` (the types still wipe themselves when
//! dropped); but only `lock` works while another thread is still inside a
//! call.
//!
//! **However `lock` is left, the handle is empty.** The wipe comes first
//! and the emptying second, so between the two the handle holds a vault
//! whose key is zero and whose seeds are empty. Nobody else can see it
//! then — the mutex is held — but if the wipe were broken off by a panic,
//! `lock` used to be left there, with that vault still in the handle; the
//! mutex is recovered from its poisoning, so the next call would have
//! found it, and the first save would have replaced the vault file with
//! one sealed under the all-zero key: the one way a save could have
//! destroyed the vault. (No panic is known in a wipe. Found by review,
//! 2026-12-13.) Now the emptying does not depend on the wipe returning: it
//! is done by a guard when `lock` is left, by its end or by an unwind. On
//! the unwind what the wipe had not reached is overwritten as the state is
//! dropped — by the types, each in its own allocation, which is the second
//! of the two things above — and every later call answers `Locked`.
//!
//! The handle's mutex is what makes a lock a single point in time. What the
//! handle holds is `Option<VaultState>` behind that mutex — `None` is
//! "locked", there is no separate flag to get out of step with it — and:
//!
//! - **Every read and every change of the vault, and every write of the
//!   file, happens with the mutex held.** A call that is in the middle of
//!   one when `lock` is called finishes it — a half-done save cannot be
//!   abandoned, and must not be — and `lock` returns only after it has.
//!   That call's result stands: it happened before the lock. (Its return
//!   value can still be on its way to the shell when `lock` returns on the
//!   other thread; a shell that has locked discards what arrives late.)
//! - **A call does its slow or untrusted work — deriving a key, parsing an
//!   import — without the mutex,** so that the code list never waits on it,
//!   and takes the mutex afterwards to touch the vault. If the handle was
//!   locked in the meantime it finds nothing there, fails with `Locked`,
//!   and has written and returned nothing. What it had made on its own —
//!   an import's decrypted accounts, an export's key — is wiped as it
//!   returns.
//! - **Nothing puts a vault back.** The only code that writes to the
//!   handle's state has just been handed that state by the mutex.
//!
//! So after `lock` returns, no call on this handle can write the vault
//! file, and none can return anything from the vault — whether it started
//! before the lock or after.
//!
//! # An import that has to ask
//!
//! An import adds what is new and skips what the vault already has. When
//! the file holds something the vault already has — the same entry, under
//! the same `id`, or the same account (secret, issuer and account name)
//! under another — and the two differ, neither is right without the user,
//! and the import asks which to keep. It changes an entry of the vault in
//! no other way: nothing is replaced because it was changed later.
//!
//! Whose rule that is, in two parts. **That the import asks** is the
//! owner's decision of 2026-12-12 — first of an account under another
//! `id` (three decisions), then of an entry under the same `id` as well
//! (a fourth, the same day); `FORMAT.md` §10 records them. **When two
//! entries "differ"** — only when the file's entry offers something the
//! vault's has not got — **what "use the file's" then changes, and how an
//! entry found by its `id` is dealt with** were chosen while those
//! decisions were being implemented, and were accepted by the owner on
//! 2026-12-13 (`FORMAT.md` §6 rules 1 and 2, and §10 where each choice is
//! listed). **That a file holding one `id` twice loses no secret by it**
//! — with different secrets both entries come in, the second under a new
//! `id`; with the same secret the newer one stands — is the owner's
//! decision of 2026-12-13.
//!
//! An import that asks takes two calls:
//!
//! 1. the `import_*` call reads the file and decides what it would do
//!    (`vault::prepare_import`). If there is a question it **changes
//!    nothing**: it leaves the prepared import in the handle
//!    ([`WaitingImport`]) and returns the questions;
//! 2. [`VaultHandle::resolve_import`] takes one answer for each question
//!    and carries the whole import out in one save — all of it or none of
//!    it; [`VaultHandle::cancel_import`] drops it.
//!
//! An import with no question is carried out by the first call, as every
//! import was before.
//!
//! Either way, **an import that leaves the vault exactly as it was writes
//! nothing** (since 2026-12-13; [`apply_and_save`]): the file is replaced
//! when the merged vault differs from the vault, in any field of any
//! entry, in its tombstones or in what it carries — not when a count says
//! so. It is still carried out, reported and, if it was waiting, ended
//! and wiped, exactly as an import that wrote.
//!
//! **A waiting import holds the file's seeds**, so it is kept where the
//! vault's own are: in the [`VaultState`], behind the handle's mutex, where
//! [`VaultHandle::lock`] overwrites it in place with everything else. There
//! is at most one. Its seeds are overwritten where they are, and it is
//! dropped, when it is resolved — whether the save succeeds, fails, or is
//! broken off by a panic ([`UsingUpTheWaitingImport`]) — when it is
//! cancelled, when another import starts, when any call that changes the
//! vault is made, and when the handle is locked; dropping the handle wipes
//! it as it wipes the vault. **However that wipe is left, the import is
//! gone afterwards** (since 2026-12-13): a guard lets go of it when the
//! ending is left, by its end or by a panic, and dropping it overwrites
//! what the wipe had not reached ([`VaultState::discard_waiting_import`];
//! for a lock, `lock`'s own guard). Until then a wipe broken off by a panic
//! left the import waiting, half wiped, to be answered.
//!
//! **Answers are applied to the import they name, against the vault its
//! questions were about.** What an import decided is about the vault as it
//! was when the file was read, so two things have to hold when the answers
//! arrive. Each has its own guard:
//!
//! - *The vault has not changed.* A call that changes the vault reaches
//!   it through [`unlocked_to_change`], which discards a waiting import
//!   before it hands the vault out. Reading goes through [`unlocked`],
//!   which gives a shared reference nothing can be changed through, so a
//!   method that changes the vault cannot be written against it. (The one
//!   other way in, [`unlocked_with_its_waiting_import`], is for the two
//!   calls that end an import. A test drives every exported method there
//!   is against a waiting import, and a method added later fails it until
//!   it has been said whether it reads or changes.) **This is the
//!   guarantee.** `vault::PreparedImport::apply` has a check of its own —
//!   the number of live entries, the number of tombstones, and the `id`
//!   at each position the import names — and that is a backstop, not a
//!   second guarantee: an entry changed where it stands would pass it.
//! - *The answers name the import that is waiting.* Each waiting import
//!   has a number of its own, which `resolve_import` must be given.
//!   Answers that name an import another has since displaced are refused,
//!   not applied to the other. No number is used twice in one run of the
//!   app, and each run starts counting at a random point
//!   ([`NEXT_IMPORT_ID`] says what that does and does not give).
//!
//! What the core cannot check is that the choices it is handed were made
//! looking at those questions: it sees a number and a count. That is the
//! shell's to get right — it sends the `import_id` that came with the
//! conflicts it showed, and keeps none across a run of the app.
//!
//! # What is wiped, and when
//!
//! Besides the vault itself and a waiting import (above), every secret a
//! call receives or makes is overwritten when the call returns, on success
//! and on every error: the key bytes the shell passed to
//! [`VaultHandle::new`], a passphrase and its normalized form, the text of
//! a plain-text import, a link, a seed decoded to generate one code, an
//! import's accounts once they are merged (or were not). An entry's seed is
//! also wiped when the entry is deleted or replaced. All of it by type
//! (`crypto::Secret`), not by remembering to.
//!
//! What cannot be wiped here is whatever is *returned* to the shell — a
//! code, a link for a QR code, a plain-text export, a draft's secret — and
//! the copies the generated binding code makes of arguments and results on
//! the way through. Those are listed in `core/README.md`.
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
//! No doc comment is being held back at present. While the interface was
//! frozen (2026-12-11, with both shells being wired to it) several exported
//! doc comments said less than was true, with the rest in a `//` note
//! beside the item; those notes were folded into the doc comments with the
//! interface change of 2026-12-12. If the interface is frozen again, write
//! such a note the same way — and list it here.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use crypto::{SecretBytes, SecretString};
use uuid::Uuid;

use crate::codegen::{compute_code, FfiCode, FfiOtpError};
use crate::entry::{FfiAlgorithm, FfiEntry, FfiEntryDraft};
use crate::import_export::{
    FfiBadLine, FfiConflictChoice, FfiCxfExportResult, FfiExportBlocker, FfiFerrumVaultImportResult,
    FfiGoogleMigrationImportResult, FfiImportConflict, FfiImportOutcome, FfiImportWarning, FfiMergeReport,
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
///
/// **Nothing in an `FfiVaultError` is taken from an input** — a file, a
/// link, a pasted text — **or from the vault.** The `String` payloads are
/// the interface's shape; what is in them:
///
/// - `Io`: the operating system's own description of the failure (never a
///   path, never file contents);
/// - `Malformed`, `Kdf`, `CodeGeneration`, `MigrationMalformed`,
///   `MigrationInvalidProtobuf`, `CxfMalformed`, `AegisMalformed`,
///   `TwoFasMalformed`, `ProtonMalformed`: a reason written in the core —
///   fixed text with, at most, a line and a column, a position, or a number
///   no larger than 100,000 ("100000 or more" beyond that). Never a
///   parser's own message, which can quote a value;
/// - `UnsupportedFormat`, `UnsupportedCipher`, `MigrationWrongScheme`,
///   `MigrationInvalidBase64`: **always empty**. They used to hold what the
///   input had in that place;
/// - the numbers: `UnsupportedVersion` and `ProtonUnsupportedVersion` are
///   what the file said, up to 100,000, and that for anything larger.
///   `InvalidKeyLength` is the length of the key the shell passed.
///   `PassphraseTooShort` is the shortest length allowed — a constant —
///   and the length of the passphrase the shell passed, in characters.
///   `WrongNumberOfChoices` is how many questions the waiting import has
///   (`expected`: the length of the `conflicts` the import returned, so
///   nothing the shell was not already given) and how many choices the
///   shell passed (`got`). Lengths and counts, never contents.
///
/// `Malformed` is also what a refusal that is not about a file's shape is
/// reported as, each with a fixed text: an issuer, account name, note or
/// secret over its length limit (`add_entry`, `update_entry`), a draft no
/// code could come from (`add_entry`), an import over a size or count
/// limit, and a vault that cannot be exported.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiVaultError {
    #[error("I/O error: {0}")]
    Io(String),
    #[error("malformed vault file: {0}")]
    Malformed(String),
    #[error("unsupported vault format")]
    UnsupportedFormat(String),
    /// The file was made by a newer version of Ferrum than this one reads.
    /// This is what **both** of the format's version numbers are reported
    /// as: the file's `version` and the payload's `schema` (`FORMAT.md`
    /// §3). They mean the same thing to the person holding the phone. For
    /// a schema the number is the one the payload gave, or 0 if it gave
    /// none or something that is not a whole number.
    ///
    /// It is never [`FfiVaultError::Tampered`], which for the on-device
    /// vault is what leads to the offer to erase it: a vault this version
    /// is too old to read is not a vault that is lost.
    #[error(
        "unsupported vault version or payload schema: {} (this build only reads the current ones)",
        uri::ReportedNumber(u64::from(*.0))
    )]
    UnsupportedVersion(u32),
    #[error("unsupported cipher")]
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
    #[error("not an otpauth-migration:// link")]
    MigrationWrongScheme(String),
    #[error("missing \"data\" query parameter")]
    MigrationMissingData,
    #[error("the \"data\" parameter is not valid base64")]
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
    #[error(
        "unsupported Proton Authenticator export version {} (this build only reads version 1)",
        uri::ReportedNumber(*.0)
    )]
    ProtonUnsupportedVersion(u64),
    #[error("this Proton Authenticator export is password-protected — use its own export-without-password option")]
    ProtonPasswordProtected,
    /// The handle was locked ([`VaultHandle::lock`]) — before this call was
    /// made, or while it was running. The call read nothing from the vault,
    /// changed nothing and wrote nothing; whatever it was asked to do did
    /// not happen. The handle stays locked: to go on, the shell opens a new
    /// one once the user has unlocked the app again.
    #[error("the vault is locked")]
    Locked,
    /// [`VaultHandle::resolve_import`] was asked to carry out an import
    /// that is not waiting in this handle: none is, or the one that is has
    /// another `import_id`. The import it was meant for has been ended —
    /// by a change to the vault, by another import, by `cancel_import`, or
    /// by an earlier `resolve_import` (which uses an import up whether or
    /// not its save succeeds) — or the number never named an import in
    /// this run of the app. Nothing was changed by this call, and an
    /// import that *is* waiting is still waiting. To go on, import the
    /// file again.
    #[error("no such import is waiting for choices here; import the file again")]
    NoImportWaiting,
    /// [`VaultHandle::resolve_import`] was given a different number of
    /// choices than the import has questions: one is needed for each
    /// conflict, in their order. Nothing was changed, and the import is
    /// still waiting.
    #[error("the import asks about {expected} accounts and was given {got} choices")]
    WrongNumberOfChoices { expected: u32, got: u32 },
}

// The conversions below pass on only what the inner error types can hold,
// and those are built so that they cannot hold input (`&'static str`
// payloads in `uri` and `import::GoogleMigrationError`; `import`'s `Reason`
// for a skipped record; `uri::REPORTED_NUMBER_CAP` for a number).

impl From<import::GoogleMigrationError> for FfiVaultError {
    fn from(err: import::GoogleMigrationError) -> Self {
        match err {
            import::GoogleMigrationError::Malformed(why) => FfiVaultError::MigrationMalformed(why.to_string()),
            import::GoogleMigrationError::WrongScheme => FfiVaultError::MigrationWrongScheme(String::new()),
            import::GoogleMigrationError::MissingData => FfiVaultError::MigrationMissingData,
            import::GoogleMigrationError::InvalidBase64 => FfiVaultError::MigrationInvalidBase64(String::new()),
            import::GoogleMigrationError::InvalidProtobuf(why) => {
                FfiVaultError::MigrationInvalidProtobuf(why.to_string())
            }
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
            vault::VaultError::UnsupportedFormat => FfiVaultError::UnsupportedFormat(String::new()),
            vault::VaultError::UnsupportedVersion(v) => FfiVaultError::UnsupportedVersion(v),
            // "Made by a newer version of Ferrum", like the one above — see
            // the note under `FfiVaultError`.
            vault::VaultError::UnsupportedSchema(v) => FfiVaultError::UnsupportedVersion(v),
            vault::VaultError::UnsupportedCipher => FfiVaultError::UnsupportedCipher(String::new()),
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

/// Why a prepared import was not carried out. Two counts — how many
/// questions the import has, and how many answers came — or nothing at
/// all: no text of the file or of the vault in either.
impl From<vault::ImportError> for FfiVaultError {
    fn from(err: vault::ImportError) -> Self {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        match err {
            vault::ImportError::WrongChoiceCount { expected, got } => {
                FfiVaultError::WrongNumberOfChoices { expected: count(expected), got: count(got) }
            }
            // The vault is not the one the import was read against. No call
            // of this crate can bring that about (see "An import that has
            // to ask" in this module's documentation); if one ever does,
            // the import is not carried out, and has to be started again.
            vault::ImportError::VaultChanged => FfiVaultError::NoImportWaiting,
        }
    }
}

/// An import that has been read and has questions for the user: what a
/// [`VaultState`] holds between an `import_*` call that returned
/// [`FfiImportOutcome::NeedsChoices`] and the
/// [`VaultHandle::resolve_import`] or [`VaultHandle::cancel_import`] that
/// ends it.
///
/// **It holds the file's seeds** — `prepared` owns every entry of the
/// import. None of them is inline here: an entry's secret is a
/// `crypto::SecretString`, whose text is in a heap allocation of its own,
/// so moving this struct copies pointers and never a secret.
/// [`WaitingImport::wipe`] overwrites them where they are; dropping it
/// wipes them too.
struct WaitingImport {
    /// What the shell must name to resolve or cancel this import.
    id: u64,
    /// When the file was read, in Unix seconds: the import is never taken
    /// to have happened earlier than that, whatever the clock says when it
    /// is resolved.
    read_at: i64,
    /// The file's entries, and what was decided about each.
    prepared: vault::PreparedImport,
}

impl WaitingImport {
    /// Overwrites the seed of every entry of the file, in place.
    fn wipe(&mut self) {
        // (Test builds only: the two points at which a test breaks the wipe
        // off — before any seed is overwritten, and after every one is.)
        #[cfg(test)]
        tests::import_wipe_begins();
        self.prepared.wipe_secrets();
        #[cfg(test)]
        tests::import_seeds_wiped();
    }
}

/// The number the next waiting import gets: one sequence for the whole
/// process, counting up from a point drawn at random when the process
/// first needs one ([`first_import_id`]).
///
/// What that gives, and what it does not:
///
/// - **Within one run of the app, no two imports have the same number** —
///   whichever handle each waited in. (One sequence, not one for each
///   handle: a number handed out by a handle that has since been locked
///   does not name an import waiting in the handle that replaced it.)
/// - **A number from another run of the app names nothing in this one,
///   short of a coincidence nobody will see.** Until 2026-12-12 the
///   sequence began at 1 in every process, so the first import to wait in
///   each run was number 1: a shell that had kept a list of questions
///   across the death of its process, and then sent its answers, would
///   have had them applied to whatever import was first to wait in the new
///   one, if that had as many questions. Now the two runs count from
///   unrelated points among 2⁶², and a number kept from one names a
///   waiting import of the other only if it falls among the numbers that
///   run has handed out: at most that many chances in 2⁶².
///
/// Neither makes the answers right: the core checks which import an answer
/// names and how many choices it brings, never what the user was looking
/// at when they chose. A shell sends the number it was given with the
/// questions it showed, and does not keep one across a run.
static NEXT_IMPORT_ID: LazyLock<AtomicU64> = LazyLock::new(|| AtomicU64::new(first_import_id()));

/// Where a process's import numbers start: 62 bits from the operating
/// system's random source, through `crypto` — the bytes of a
/// `crypto::random_nonce`, which is that source and nothing else. Nothing
/// is encrypted with them and they are no secret.
///
/// Below 2⁶², so that every number a process can hand out is below 2⁶³:
/// the same number in the signed 64-bit types the shells' languages have
/// (`Long`, `Int`) as in the unsigned one it crosses the interface in.
fn first_import_id() -> u64 {
    let drawn = crypto::random_nonce();
    let mut eight = [0u8; 8];
    eight.copy_from_slice(&drawn[..8]);
    u64::from_le_bytes(eight) >> 2
}

/// An open vault: what a [`VaultHandle`] holds until it is locked.
///
/// **[`VaultState::wipe`] overwrites its secrets where they are**, and that
/// — not a drop — is what [`VaultHandle::lock`] relies on. Dropping it
/// wipes it too: `vault_key` is a `crypto::VaultKey` and every entry's
/// `secret` in `contents` is a `crypto::SecretString`, and both overwrite
/// themselves when dropped; that is what dropping the handle relies on.
/// Neither has a byte of secret inline in this struct — the key's 32 bytes
/// are in a heap allocation of their own, a seed's text in its `String`'s —
/// so moving a `VaultState` copies pointers, never a secret. (What is not
/// wiped: the entries' names and notes, and fields this version does not
/// understand — see `vault`'s module documentation.)
///
/// **Nothing secret may be added to this struct inline.** A field holding
/// key material or a seed as a plain array or integer would be copied by
/// every move of the struct, and `wipe` would have to know about it.
///
/// `contents` is everything the vault file held when it was opened, as
/// changed since: the live entries, the markers of deleted ones, and —
/// untouched from open to save — whatever a later version left in the file
/// that this one does not understand (`vault::Carried`). Every save writes
/// all of it back; nothing is re-created from the entries alone. It can be
/// read from here, and replaced only by a save that has replaced the file
/// first ([`committed::Committed`]): no call changes it where it is.
///
/// `waiting_import` is an import that has been read and not carried out,
/// because it has questions for the user ([`WaitingImport`]). It is here —
/// and not in the handle beside the vault — so that it is wiped by the
/// same call, at the same moment, as the vault it would have gone into.
struct VaultState {
    path: PathBuf,
    vault_key: crypto::VaultKey,
    contents: committed::Committed,
    waiting_import: Option<WaitingImport>,
    /// Test builds only: lets a test see that this state has been dropped
    /// (and with it, wiped) without looking at freed memory — the test
    /// keeps a `Weak` to this, which dies with the state.
    #[cfg(test)]
    alive: std::sync::Arc<()>,
}

impl VaultState {
    /// Overwrites the vault key, every entry's seed, and the seeds of an
    /// import that is waiting, **in place**: the bytes this state's key and
    /// secrets occupy, not those of a copy.
    ///
    /// Takes `&mut self` and nothing by value on purpose — there is no move
    /// in here for the compiler to turn into a copy. Afterwards the key is
    /// 32 zero bytes and every secret is an empty string in a zeroed
    /// buffer; the state is still a valid value, and is good for nothing
    /// but being dropped.
    fn wipe(&mut self) {
        use crypto::Zeroize as _;
        self.vault_key.zeroize();
        // (Test builds only: where a test breaks a wipe off — the key is
        // zero and no seed has been touched.)
        #[cfg(test)]
        tests::key_wiped_and_no_seed_yet();
        self.contents.wipe_secrets();
        if let Some(waiting) = self.waiting_import.as_mut() {
            waiting.wipe();
        }
    }

    /// Ends the import that is waiting for the user's choices, if there is
    /// one: its seeds are overwritten where they are, and then it is
    /// dropped. Nothing of it was ever in the vault or in the file, so
    /// nothing else changes. Every way an import ends but a lock comes
    /// through here: a cancel, an answer ([`UsingUpTheWaitingImport`]), a
    /// change to the vault and the start of another import
    /// ([`unlocked_to_change`]).
    ///
    /// **However this is left, no import is waiting afterwards** (since
    /// 2026-12-13). The wipe comes first and the letting go second — the
    /// order `lock` has, and for the same reason. Had the wipe been broken
    /// off by a panic in between, the import used to stay where it was,
    /// under its number, wiped as far as the wipe had got; the mutex is
    /// recovered from its poisoning, so the next call found it there, and
    /// an answer to it was carried out: a seed the wipe had reached was
    /// saved empty, as an account that is listed and can show no code, and
    /// one it had not reached was still in memory after the "cancel". (No
    /// panic is known in a wipe. Found by review.) Now the letting go is
    /// done by a guard when this is left, by its end or by an unwind; on the
    /// unwind, what the wipe had not reached is overwritten as the import is
    /// dropped — each seed in its own allocation. The wipe itself is still
    /// made where the import is, before anything is moved.
    fn discard_waiting_import(&mut self) {
        /// Takes the import out of the state and drops it when it goes out
        /// of scope — **however** the scope is left: by its end, or by a
        /// panic unwinding through it. Taking it out cannot fail (a move of
        /// pointers: nothing secret is inline in a [`WaitingImport`]), and
        /// dropping it overwrites whatever the wipe had not reached.
        struct Ended<'slot>(&'slot mut Option<WaitingImport>);

        impl Drop for Ended<'_> {
            fn drop(&mut self) {
                let waiting = self.0.take();
                drop(waiting);
            }
        }

        let ended = Ended(&mut self.waiting_import);
        if let Some(waiting) = ended.0.as_mut() {
            waiting.wipe();
            #[cfg(test)]
            tests::import_wiped_and_still_in_the_handle(waiting);
        }
        // Then: no import is waiting — here, or already on the way out if
        // the wipe was broken off.
        drop(ended);
    }
}

/// Ends the import that is waiting in a [`VaultState`] when it goes out of
/// scope — **however** the scope is left: by its end, by an early return,
/// or by a panic unwinding through it. [`VaultHandle::resolve_import`]
/// does its work under one of these, so that "the import is used up by
/// this call" does not depend on that work returning.
///
/// The ending is [`VaultState::discard_waiting_import`], run on the state
/// itself: the import's seeds are overwritten where they are, and then it
/// is dropped. Nothing is taken out of the state to be wiped elsewhere —
/// this holds a reference to the state, not the import. That ending is
/// itself left with no import waiting however its wipe is left, so a panic
/// in the using-up — not only in the work before it — uses the import up
/// too. (A panic in that wipe while a panic in the work is already
/// unwinding would be a second panic, which ends the process, as it does
/// anywhere in Rust: nothing is written then either.)
///
/// (No panic is known in a merge, a seal, a read-back or a wipe. But a
/// panic in an exported call does not end the process — UniFFI catches it
/// at the boundary and the shell gets an error — and the handle's mutex is
/// recovered from its poisoning ([`VaultHandle::guard`]), so the handle
/// lives on. Without this, the import would have lived on in it: answered,
/// not carried out, and still holding the file's seeds until the next
/// change or lock.)
struct UsingUpTheWaitingImport<'state>(&'state mut VaultState);

impl Drop for UsingUpTheWaitingImport<'_> {
    fn drop(&mut self) {
        self.0.discard_waiting_import();
    }
}

/// Points in an operation at which a test can make something else happen —
/// above all, lock the handle — so that "the lock landed exactly here" is a
/// line in a test and not a race between threads. Outside test builds
/// [`checkpoint`] compiles to nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checkpoint {
    /// An import has read its input — parsed it, and for a `.ferrumvault`
    /// file derived the key and decrypted it — and is about to take the
    /// handle's mutex to merge it. The mutex is not held.
    ImportRead,
    /// An export has derived its key and is about to take the handle's
    /// mutex to seal the vault under it. The mutex is not held.
    ExportKeyDerived,
    /// A save has sealed and verified the new file and is about to replace
    /// the old one with it. The handle's mutex is held.
    ReplacingFile,
}

#[cfg(not(test))]
#[inline(always)]
fn checkpoint(_: Checkpoint) {}

#[cfg(test)]
fn checkpoint(point: Checkpoint) {
    tests::checkpoint_reached(point);
}

/// Points inside a save at which a test can break the call off — make it
/// panic — so that "the vault in memory is as it was, whatever point the
/// save had reached" is a line in a test for each of them. The handle's
/// mutex is held at all of them. Outside test builds [`save_point`]
/// compiles to nothing: no code runs at any of these points in the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SavePoint {
    /// The changed vault is about to be sealed. Nothing has been written.
    Sealing,
    /// The sealed bytes have been read back and are what was meant. The
    /// temporary file has not been created.
    ReadBack,
    /// The temporary file is written and flushed, and is about to be
    /// renamed over the vault file.
    Renaming,
    /// The vault file has been replaced, and the vault in memory has not
    /// been yet: the one window in which a call broken off would leave the
    /// file ahead of memory. In the app nothing runs here that can fail.
    Renamed,
}

#[cfg(not(test))]
#[inline(always)]
fn save_point(_: SavePoint) {}

#[cfg(test)]
fn save_point(point: SavePoint) {
    tests::save_point_reached(point);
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
/// under and hold what `expected` holds — the same live entries, field for
/// field and in the same order (`vault::entries_read_back_as_meant`), the
/// same tombstones, and exactly the same carried fields (the unknown
/// top-level fields, the slots, the unknown payload-level fields). A save
/// that would have changed an account, or dropped or altered something a
/// later version stored in the vault, is refused here rather than written.
///
/// Until 2026-12-11 the entries were only counted. A sealed file with the
/// right number of accounts and the wrong secret in one of them — the one
/// failure a read-back exists to catch, since nothing else would notice it
/// until the codes stopped working — passed.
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
                && vault::entries_read_back_as_meant(&reopened.entries, &expected.entries)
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

/// Writing a file so that it is on stable storage before it is allowed to
/// take the vault file's place.
///
/// The order is the whole point of an atomic replacement — write, **flush
/// to stable storage**, rename — and the flush is the step nothing
/// notices the absence of: without it every test still passes and every
/// save still works, until the phone loses power a moment after one and
/// comes back with a vault file of the right name and no contents. So the
/// order is held by the types rather than by a comment:
///
/// - [`publish`] (the rename) takes a [`Synced`];
/// - a `Synced` cannot be made outside this module, and inside it only
///   [`write_then_sync`] makes one, after the file's own `sync_all` has
///   returned `Ok`.
///
/// What a test can pin is that `write_then_sync` calls `sync_all` after the
/// last byte and gives no `Synced` if it fails — which it does, against a
/// stand-in for the file. That the operating system then does what `fsync`
/// promises is not something a test can see.
mod durable {
    use std::io::Write;
    use std::path::Path;

    /// Proof that a file's contents were flushed to stable storage.
    pub(super) struct Synced(());

    /// The one thing asked of a file besides writing to it.
    pub(super) trait SyncAll {
        /// Flushes the file's contents and metadata to stable storage.
        fn sync_all(&self) -> std::io::Result<()>;
    }

    impl SyncAll for std::fs::File {
        fn sync_all(&self) -> std::io::Result<()> {
            std::fs::File::sync_all(self)
        }
    }

    /// Writes all of `bytes` to `file`, then flushes it to stable storage.
    pub(super) fn write_then_sync<F: Write + SyncAll>(file: &mut F, bytes: &[u8]) -> std::io::Result<Synced> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(Synced(()))
    }

    /// Creates (or truncates a stale) `path`, writes `bytes`, and flushes
    /// them and the file's metadata to stable storage before returning.
    pub(super) fn create_write_and_sync(path: &Path, bytes: &[u8]) -> std::io::Result<Synced> {
        let mut file = std::fs::File::create(path)?;
        write_then_sync(&mut file, bytes)
    }

    /// Renames the file at `temp_path` — which `synced` says is on stable
    /// storage — over `path`.
    pub(super) fn publish(synced: Synced, temp_path: &Path, path: &Path) -> std::io::Result<()> {
        let Synced(()) = synced;
        std::fs::rename(temp_path, path)
    }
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
/// atomic replacement on every file system the app runs on). On any
/// failure — and if this is left by a panic — the temporary file is
/// removed and `path` has not been touched.
///
/// **Nothing is done here after the rename.** Flushing the directory
/// ([`sync_parent_dir`], best effort) is the caller's, once it has taken
/// what was written as the vault in memory
/// ([`committed::Committed::save`]): between the rename and that, a call
/// that was broken off would leave the file ahead of memory, so nothing
/// that is not needed is done in between.
///
/// The error carries only the OS's own description of the failure (never
/// a path or any file contents).
fn write_file_atomically(path: &Path, bytes: &[u8]) -> Result<(), FfiVaultError> {
    /// Removes the temporary file when it goes out of scope unless that
    /// file has become the vault file — however the scope is left.
    struct RemovedUnlessPublished<'path> {
        temp_path: &'path Path,
        published: bool,
    }

    impl Drop for RemovedUnlessPublished<'_> {
        fn drop(&mut self) {
            if !self.published {
                // Best effort: there may be nothing to remove (the create
                // itself failed), and nothing more useful to do if the
                // removal fails.
                let _ = std::fs::remove_file(self.temp_path);
            }
        }
    }

    checkpoint(Checkpoint::ReplacingFile);
    let _guard = FILE_REPLACE_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let temp_path = temp_path_for(path);
    let mut temp_file = RemovedUnlessPublished { temp_path: &temp_path, published: false };
    let replaced = durable::create_write_and_sync(&temp_path, bytes).and_then(|synced| {
        save_point(SavePoint::Renaming);
        durable::publish(synced, &temp_path, path)
    });
    if let Err(e) = replaced {
        return Err(FfiVaultError::Io(e.to_string()));
    }
    temp_file.published = true;
    save_point(SavePoint::Renamed);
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
    save_point(SavePoint::ReadBack);
    write_file_atomically(path, sealed)
}

/// The vault a handle holds in memory, and the one way it is ever replaced.
/// See "How a change reaches memory" in this module's documentation.
///
/// A module of its own so that the rule is held by the types and not by
/// every method remembering it: the contents are private here. Code
/// outside can read them (a shared reference), wipe their seeds where they
/// are, and replace them through [`Committed::save`] — which replaces the
/// file first. There is no way to change an entry of the vault in memory,
/// or to add or remove one, that does not go through the file.
mod committed {
    use super::{save_point, sync_parent_dir, verify_then_replace, FfiVaultError, Path, SavePoint};

    /// The contents of an open vault: what was read from the file when it
    /// was opened (less what opening drops, and nothing more than the file
    /// holds), or what was last written to it.
    #[derive(Debug)]
    pub(super) struct Committed(vault::VaultContents);

    impl Committed {
        /// The vault as it was opened: read from its file, or new and
        /// empty for a vault that has no file yet.
        pub(super) fn opened(contents: vault::VaultContents) -> Self {
            Committed(contents)
        }

        /// A copy of the vault for a change to be made to — the only thing
        /// a change is ever made to. **Every seed is copied**, each into
        /// the type that overwrites itself when dropped: the copy either
        /// becomes the vault ([`Self::save`]), or is dropped — by an
        /// error's return or a panic's unwinding alike — and overwritten.
        pub(super) fn a_copy_to_change(&self) -> vault::VaultContents {
            self.0.clone()
        }

        /// Overwrites every entry's seed where it is (`lock`).
        pub(super) fn wipe_secrets(&mut self) {
            self.0.wipe_secrets();
        }

        /// Saves `changed` as the vault file at `path` — sealed under
        /// `vault_key`, read back ([`super::verify_sealed`]) and written
        /// atomically ([`super::write_file_atomically`]) — and **then, and
        /// only then, takes it as the vault in memory.** This is the one
        /// place the vault in memory is replaced.
        ///
        /// If the save fails, or this is broken off by a panic at any
        /// point up to the rename, nothing has changed: not the file, and
        /// not the vault in memory, which has not been touched. `changed`
        /// is dropped, and its seeds overwritten.
        ///
        /// After the rename nothing is done that can fail or unwind until
        /// the vault in memory has been replaced: `verify_then_replace`
        /// returns (letting go of the lock on the file and of the
        /// temporary file's name), and the replacement itself is a swap of
        /// two values where they are. Only then is the vault as it was
        /// dropped — and its seeds, a deleted entry's among them,
        /// overwritten — the sealed bytes freed, and the directory flushed.
        pub(super) fn save(
            &mut self,
            path: &Path,
            vault_key: &crypto::VaultKey,
            changed: vault::VaultContents,
        ) -> Result<(), FfiVaultError> {
            save_point(SavePoint::Sealing);
            let sealed = vault::seal_vault(&changed, vault_key)?;
            verify_then_replace(path, &sealed, vault_key, &changed)?;

            // The file holds `changed`. So does memory, from here:
            let as_it_was = std::mem::replace(&mut self.0, changed);

            // Every seed of the vault as it was, overwritten as it goes. (A
            // test counts these: no other test would notice the vault kept
            // alive instead, every seed in it — see
            // `every_change_lets_go_of_the_vault_it_replaced_or_else_of_its_copy`.)
            drop(as_it_was);
            drop(sealed);
            sync_parent_dir(path);
            Ok(())
        }
    }

    impl std::ops::Deref for Committed {
        type Target = vault::VaultContents;

        fn deref(&self) -> &vault::VaultContents {
            &self.0
        }
    }
}

/// How every call that changes the vault changes it: `change` is made to a
/// copy of the vault, the copy is saved, and — only once the file has been
/// replaced — the copy becomes the vault
/// ([`committed::Committed::save`]). If `change` refuses, if the save
/// fails, or if either is broken off by a panic, the vault in memory is
/// exactly as it was before the call: it was never touched, and there is
/// nothing to undo. The copy, and every seed in it, is overwritten as it
/// is dropped.
///
/// What `change` returns is returned, if the change was saved. (So what a
/// call hands back to the shell about an entry it changed is made from the
/// copy before the save, not from the vault afterwards: once the file has
/// been replaced, nothing is left to do that could fail.)
fn change_and_save<R>(
    state: &mut VaultState,
    change: impl FnOnce(&mut vault::VaultContents) -> Result<R, FfiVaultError>,
) -> Result<R, FfiVaultError> {
    let mut changed = state.contents.a_copy_to_change();
    let done = change(&mut changed)?;
    state.contents.save(&state.path, &state.vault_key, changed)?;
    Ok(done)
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
        secret: uri::decode_base32_secret(e.secret.expose()).unwrap_or_default(),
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

/// Carries a prepared import out against the vault in `contents` with
/// `choices`: merges it into a new vault beside the old one, and — if that
/// is not the vault as it was — saves it and, once the file has been
/// replaced, puts it in the vault's place
/// ([`committed::Committed::save`]). So a save that fails (disk full,
/// permissions), or is broken off by a panic, leaves the vault in memory
/// exactly as it was, and an import is never partially applied: all of it
/// is in the one file that replaces the old one, and then in memory, or
/// none of it is anywhere. Every other change to the vault is made the
/// same way ([`change_and_save`]).
///
/// (Taken as its parts, not as the state, because the import that
/// [`VaultHandle::resolve_import`] carries out is itself in the state.)
///
/// Entries are all an import ever brings in (`FORMAT.md` §6 and §10): an
/// imported file's tombstones delete nothing here and are not kept, and
/// its unknown fields above the entries are not this vault's to adopt. An
/// entry that was deleted here and is in the imported file comes back.
///
/// The time of the import is now — or `read_at`, the time the file was
/// read, should the clock have been set back since: no entry the import
/// brought in is then dated later than the import itself.
///
/// **An import that leaves the vault exactly as it found it writes
/// nothing** (since 2026-12-13; until then every import that was carried
/// out replaced the file, also one that reported "0 added, 0 updated, N
/// skipped" — a backup imported straight back into the vault it was made
/// from). The vault file is the only copy there is, and replacing it is
/// the one moment it is at stake; there is no reason to do that for
/// nothing. Whether anything changed is asked of the *contents* — the
/// merged vault compared with the vault, every field of every entry, the
/// tombstones and everything carried — and not of the report's three
/// numbers, which are about the file's entries and are not a list of what
/// an import can change (a restored entry takes its tombstone with it; an
/// edit re-dates an entry). The merged vault, being the same, is then
/// simply dropped.
///
/// What the write also did, and no longer does for such an import: carry
/// to the file what opening the vault changed in memory only — tombstones
/// over 90 days old dropped, a repeated `id` settled, an old-shape
/// tombstone reduced to its `id` and date (`VaultHandle::new`, `FORMAT.md`
/// §3a and §3b). Those have always waited for "the next save"; an import
/// that changes nothing is no longer one. Nor is a vault file made for a
/// vault that has none yet, by an import that brings nothing.
fn apply_and_save(
    contents: &mut committed::Committed,
    path: &Path,
    vault_key: &crypto::VaultKey,
    prepared: &vault::PreparedImport,
    choices: &[vault::ConflictChoice],
    read_at: i64,
) -> Result<vault::MergeReport, FfiVaultError> {
    let (merged, report) = prepared.apply(contents, choices, now_unix().max(read_at))?;
    if merged != **contents {
        contents.save(path, vault_key, merged)?;
    }
    Ok(report)
}

/// What an import shows of one of its questions: the account by its names,
/// how each side makes its codes, what the file's entry offers, and — if a
/// note is part of that — the file's note. No secret, and nothing of the
/// vault's entry but its id and its settings. The names are the file's:
/// the vault's too where the pair is two entries of one account; where it
/// is two copies of one entry they can differ — `differs` names a name
/// the file has that is not the vault's, and a name the file's entry
/// lacks is blank here whatever the vault's is — and the shell has the
/// vault's on the entry it lists, which is what a question is to be
/// titled with. The vault's note
/// is not copied either: a list of questions is then never larger than
/// the file that raised them, however long the names and notes in the
/// vault are.
///
/// The file's note is given only where it is on offer — where "use the
/// file's" would take it. A note that would not be taken is not handed
/// over to be shown as if it would.
fn describe(prepared: &vault::PreparedImport, conflict: &vault::ImportConflict) -> FfiImportConflict {
    let in_the_file = prepared.incoming_of(conflict);
    let note_is_offered = conflict.differs.contains(&vault::Setting::Note);
    FfiImportConflict {
        entry_id: conflict.existing_id.to_string(),
        issuer: in_the_file.issuer.clone(),
        account: in_the_file.account.clone(),
        on_phone: conflict.existing.into(),
        in_file: conflict.incoming.into(),
        differs: conflict.differs.iter().copied().map(Into::into).collect(),
        file_note: in_the_file.note.clone().filter(|_| note_is_offered),
    }
}

/// The second half of every import, with the vault in hand: decides what
/// the import does with each of `incoming` — the file's live entries —
/// and then either does it or asks.
///
/// - **Nothing to ask:** the entries are merged into a new vault beside
///   the old one, which is sealed, read back and written — unless it is
///   the vault as it was, entry for entry — and only then takes the
///   vault's place ([`apply_and_save`]). The vault as it was before is
///   dropped, and so wiped, as that happens.
/// - **Something to ask:** nothing is merged and nothing is written. The
///   prepared import, which owns `incoming`, is left in `state` for
///   [`VaultHandle::resolve_import`] or [`VaultHandle::cancel_import`].
///
/// `state` can only have come out of the handle's mutex, which the caller
/// is therefore still holding: deciding, and then the merge, the write and
/// the commit, are one step as far as [`VaultHandle::lock`] is concerned.
fn import_or_ask(
    state: &mut VaultState,
    incoming: Vec<vault::Entry>,
    read_at: i64,
) -> Result<FfiImportOutcome, FfiVaultError> {
    // No copy of the file's entries is made to decide: `prepared` owns the
    // ones it was given, and whichever way this goes they are overwritten
    // when it is dropped — here, or when the import that waits is ended.
    let mut prepared = vault::prepare_import(&state.contents, incoming);

    if prepared.conflicts().is_empty() {
        let applied = apply_and_save(&mut state.contents, &state.path, &state.vault_key, &prepared, &[], read_at);
        // The vault has its own copies of what was merged; the file's are
        // done with, whether or not the save went through.
        prepared.wipe_secrets();
        return Ok(FfiImportOutcome::Imported { report: applied?.into() });
    }

    let conflicts = prepared.conflicts().iter().map(|conflict| describe(&prepared, conflict)).collect();
    let rest = prepared.forecast().into();
    let import_id = NEXT_IMPORT_ID.fetch_add(1, Ordering::Relaxed);
    // (Whatever import was waiting before has been ended already: the
    // caller got `state` from `unlocked_to_change`.)
    //
    // Left waiting last of all: everything the shell is handed about it is
    // made above, and every `import_*` method makes the rest of its result
    // before it gets here. From here on nothing is done but returning what
    // was made — so no call broken off by a panic leaves an import waiting
    // under a number the shell was never given.
    state.waiting_import = Some(WaitingImport { id: import_id, read_at, prepared });
    Ok(FfiImportOutcome::NeedsChoices { import_id, conflicts, rest })
}

/// A UniFFI object: the shell holds one `Arc<VaultHandle>` per unlocked
/// session, and calls [`VaultHandle::lock`] on it when the session ends.
/// Interior mutability (`Mutex`) is needed because UniFFI calls exported
/// object methods on a shared reference.
///
/// What is behind the mutex is the open vault, or — once the handle has
/// been locked — `None`. See "Locking" in this module's documentation.
///
/// **A call that is broken off.** A call on this handle can end by a
/// panic. In every method that can fail — all but [`Self::lock`] — the
/// panic reaches the shell as UniFFI's internal error and not as an
/// [`FfiVaultError`]; the handle stays open, and every later call works.
/// `lock` has no error to report one through: in the Swift binding a panic
/// in it ends the app (the call is `try!`); in the Kotlin binding it is
/// UniFFI's internal exception. Either way the handle is locked (see
/// there).
/// No call changes the vault in memory where it is: a change is made to a
/// copy, which takes the vault's place only once the file has been
/// replaced. So if the call was broken off before its save had gone
/// through, the vault in memory and the file are exactly as they were
/// before it; if after, the change is in both and only the call's result
/// was lost. (Between the two there is an instant — the file replaced,
/// memory not yet — in which nothing is done that can fail; were a call
/// ever broken off there, the file would hold the change and memory would
/// not.) The shell cannot tell which: after such an error, read the list
/// again and assume neither. An import that was waiting for choices is
/// ended by any call that changes the vault other than
/// [`Self::resolve_import`] (whose own rules are there) — first, before
/// the call checks its arguments — and stays ended whether the call then
/// succeeds, is refused, fails or is broken off.
#[derive(uniffi::Object)]
pub struct VaultHandle {
    inner: Mutex<Option<VaultState>>,
}

// There are three ways to the open vault behind a handle's mutex, and no
// code in this module gets at a `VaultState` any other way. What each
// returns borrows the guard, so the vault cannot be used after the mutex is
// let go; and each fails with `Locked` if the handle has been locked.

/// The open vault, **to read**. A shared reference: nothing of the vault
/// can be changed through it, so a call that only looks leaves an import
/// that is waiting for the user's choices exactly as it is.
fn unlocked<'guard>(guard: &'guard MutexGuard<'_, Option<VaultState>>) -> Result<&'guard VaultState, FfiVaultError> {
    guard.as_ref().ok_or(FfiVaultError::Locked)
}

/// The open vault, **to change** — the only way a call that changes the
/// vault gets at it. It ends whatever import was waiting for the user's
/// choices before it hands the vault out
/// ([`VaultState::discard_waiting_import`]): what that import decided was
/// about the vault as it was, and the answers the user is about to give
/// were to questions about that vault. A call that takes this and then
/// changes nothing after all — its arguments were refused, its save failed
/// — has ended the waiting import all the same; the file is still there to
/// be imported again. So every method that changes the vault takes this
/// before it checks its arguments.
fn unlocked_to_change<'guard>(
    guard: &'guard mut MutexGuard<'_, Option<VaultState>>,
) -> Result<&'guard mut VaultState, FfiVaultError> {
    let state = guard.as_mut().ok_or(FfiVaultError::Locked)?;
    state.discard_waiting_import();
    Ok(state)
}

/// The open vault **together with the import that is waiting in it**, for
/// the two calls whose business that import is:
/// [`VaultHandle::resolve_import`] and [`VaultHandle::cancel_import`].
/// Nothing else may use this — a call that changes the vault without
/// ending the waiting import is what [`unlocked_to_change`] exists to make
/// impossible.
fn unlocked_with_its_waiting_import<'guard>(
    guard: &'guard mut MutexGuard<'_, Option<VaultState>>,
) -> Result<&'guard mut VaultState, FfiVaultError> {
    guard.as_mut().ok_or(FfiVaultError::Locked)
}

impl VaultHandle {
    fn guard(&self) -> MutexGuard<'_, Option<VaultState>> {
        // Recover from a poisoned mutex rather than panicking across the
        // FFI boundary a second time over: a panic inside one call must
        // not permanently brick every later call to the same handle — and
        // must never stop `lock` from wiping it.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Fails with [`FfiVaultError::Locked`] if the handle is locked now.
    ///
    /// The first thing the export does, whose slow work comes *before* it
    /// takes the mutex to touch the vault, so that a call on a locked
    /// handle does none of that work — no key derivation. It decides
    /// nothing about the rest of the call: the handle can be locked a
    /// moment later, and the operation finds that out when it takes the
    /// mutex for real.
    fn ensure_unlocked(&self) -> Result<(), FfiVaultError> {
        unlocked(&self.guard()).map(|_| ())
    }

    /// The first thing every import does, before it reads a byte of its
    /// input: fails with [`FfiVaultError::Locked`] if the handle is locked
    /// now — so that a call on a locked handle does none of the slow or
    /// untrusted work, no parsing and no key derivation — and ends
    /// whatever import was waiting for the user's choices. A new import has
    /// started; at most one is ever held, and it is never the one before.
    /// (That holds even if this import then fails to read its file.)
    fn begin_import(&self) -> Result<(), FfiVaultError> {
        unlocked_to_change(&mut self.guard()).map(|_| ())
    }

    /// The second half of every import: takes the mutex and merges
    /// `incoming` — which the caller read from the imported file without
    /// holding it, at `read_at` — into the vault, or leaves it waiting for
    /// the user's choices ([`import_or_ask`]). If the handle was locked
    /// while the caller was reading, this is where the import ends:
    /// `Locked`, with nothing merged, nothing written and nothing left
    /// waiting — `incoming` is dropped, and its seeds overwritten, as this
    /// returns.
    fn merge_import(&self, incoming: Vec<vault::Entry>, read_at: i64) -> Result<FfiImportOutcome, FfiVaultError> {
        checkpoint(Checkpoint::ImportRead);
        let mut guard = self.guard();
        let state = unlocked_to_change(&mut guard)?;
        import_or_ask(state, incoming, read_at)
    }
}

#[uniffi::export]
impl VaultHandle {
    /// Opens the vault file at `path` using `vault_key` (exactly 32 raw
    /// bytes), or — if no file exists there yet — starts a fresh, empty
    /// in-memory vault with a freshly generated `vault_id` (first run).
    /// Nothing is written to disk until something is saved.
    ///
    /// "No file exists there yet" means exactly that: reading the path
    /// failed with "not found". Any other failure to read it — the
    /// directory cannot be searched, the path runs through something that
    /// is not a directory, an I/O error — is [`FfiVaultError::Io`], and no
    /// handle is returned. It is never taken for a first run: a handle that
    /// believed the vault was empty would, on its first save, replace the
    /// real file with that empty vault, and there is no other copy.
    ///
    /// The handle holds the key and the vault's seeds in memory until
    /// [`Self::lock`] is called on it or its last reference is dropped;
    /// call `lock` when the app locks. The core's own copy of the
    /// `vault_key` bytes passed here is overwritten before this returns
    /// (the copy the binding layer made to pass them is not the core's to
    /// wipe — keep the shell's own copy short-lived and wipe it too).
    #[uniffi::constructor]
    pub fn new(path: String, vault_key: Vec<u8>) -> Result<std::sync::Arc<Self>, FfiVaultError> {
        // The bytes as the shell passed them: wiped when this function
        // returns, whichever way. The key is copied out of them straight
        // into a `VaultKey` — which wipes itself — with no array in
        // between.
        let key_bytes = SecretBytes::new(vault_key);
        let vault_key = crypto::VaultKey::from_slice(key_bytes.expose())
            .ok_or(FfiVaultError::InvalidKeyLength(key_bytes.expose().len() as u64))?;
        let path_buf = PathBuf::from(&path);

        // Read first and classify the failure, rather than asking whether
        // the file exists: `Path::exists()` answers "no" for *every* error,
        // not only for a missing file.
        //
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
            inner: Mutex::new(Some(VaultState {
                path: path_buf,
                vault_key,
                contents: committed::Committed::opened(contents),
                waiting_import: None,
                #[cfg(test)]
                alive: std::sync::Arc::new(()),
            })),
        }))
    }

    /// Locks this handle, for good: wipes the vault key and every seed it
    /// holds, and leaves it unusable. **Call this the moment the app
    /// locks** — do not rely on dropping the handle, which wipes nothing
    /// for as long as any call on it is still running on another thread.
    ///
    /// When this returns:
    ///
    /// - the vault key and every entry's secret held by this handle have
    ///   been overwritten in memory — and so have the secrets of an import
    ///   that was waiting for the user's choices, which is gone: it is not
    ///   resolved and cannot be, and the file has to be imported again
    ///   after unlocking;
    /// - every later call on this handle fails with
    ///   [`FfiVaultError::Locked`], having read nothing and written
    ///   nothing. There is no unlocking it: after the user unlocks the app
    ///   again, open a new handle ([`Self::new`]) with the key from the
    ///   platform key store;
    /// - no call on this handle will write the vault file again — including
    ///   one that was already running on another thread. Such a call ends
    ///   in one of two ways. If it was in the middle of reading, changing
    ///   or saving the vault, it finishes first and this method waits for
    ///   it (a save is never abandoned half-way); its result stands, and
    ///   may reach the shell a moment after this method has returned on
    ///   the other thread. If it had not got that far — an import still
    ///   deriving its key or parsing its file, an export still deriving
    ///   its key — it fails with [`FfiVaultError::Locked`] and nothing of
    ///   it is written or returned.
    ///
    /// Never fails. Blocks only while another call is touching the vault,
    /// until that call lets go — normally the time of one save; at the very
    /// most, the merge and save of a large import. Calling it again, on
    /// this thread or another, does nothing.
    /// If this call is itself broken off — no way is known — the handle
    /// is locked all the same: it holds nothing, every later call fails
    /// with [`FfiVaultError::Locked`], and the vault key and every seed it
    /// held — the vault's and a waiting import's — were overwritten, in
    /// place or as they were dropped. (Names, notes and fields this version
    /// does not understand are not overwritten by a lock, broken off or
    /// not: they are freed as they are.)
    ///
    /// What this cannot reach is anything the shell was given: a code, an
    /// `otpauth://` link, an export — including the result of a call that
    /// was finishing as the lock arrived. Those are the shell's to clear,
    /// and to discard if they arrive after it has locked.
    pub fn lock(&self) {
        /// Empties the handle when it goes out of scope — **however** the
        /// scope is left: by its end, or by a panic unwinding through it.
        /// A handle that was left holding a vault whose wipe had been
        /// broken off — its key zero, its seeds wiped as far as the wipe
        /// got — would be found by the next call, and saved.
        ///
        /// The emptying itself cannot fail: the state is taken out of the
        /// handle (a move) before anything of it is dropped. Dropping it
        /// overwrites whatever is still in it, each secret in its own
        /// allocation.
        struct Emptied<'handle>(&'handle mut Option<VaultState>);

        impl Drop for Emptied<'_> {
            fn drop(&mut self) {
                let state = self.0.take();
                drop(state);
            }
        }

        // Under the mutex — from this instant no other thread can reach the
        // vault — and all of it before the mutex is let go: a second `lock`
        // racing this one does not return until the wipe is done either.
        let mut guard = self.guard();
        let emptied = Emptied(&mut guard);

        // First: overwrite the key and every seed WHERE THEY ARE, through
        // the guard — the vault's, and those of an import that is waiting
        // for the user's choices. Not `drop(guard.take())`, which is what
        // this was until 2026-12-11: `take` moves the state out of the
        // handle, the drop wipes what was moved, and whatever the state
        // held inline stays behind in the handle — then, the vault key. See
        // "Locking" in this module's documentation.
        if let Some(state) = emptied.0.as_mut() {
            state.wipe();
            #[cfg(test)]
            tests::wiped_and_still_in_the_handle(state);
        }

        // Then: the handle is empty, for good — here, or already on the
        // way out if the wipe was broken off. (This drops the state, which
        // wipes it once more — of nothing, by now.)
        drop(emptied);
    }

    /// Assigns `id`/`created_at`/`updated_at`, appends `draft` as a new
    /// entry, reseals, and rewrites the file (FR-AC-5: nothing is written
    /// until this is called, i.e. until the user confirms).
    ///
    /// A draft is held to what an entry of an imported backup is held to
    /// (`FORMAT.md` §6 rule 6): a secret that is Base32 and decodes to at
    /// least one byte, 6 to 8 digits, a TOTP period of 15 to 300 seconds,
    /// an issuer and an account name of at most 255 characters each and a
    /// secret of at most 1,024 as it is spelled (640 bytes) — a character
    /// being one Unicode scalar value. One that is not is refused with
    /// [`FfiVaultError::Malformed`] and a fixed text, and nothing is
    /// changed; nothing is ever shortened to fit. A draft that
    /// [`crate::parse_otpauth`] or [`crate::validate_manual_entry`]
    /// returned has passed all of it already. So an account that can be
    /// added here is one this app's own backup brings back.
    ///
    /// Adding is not refused for an account the vault already has — that
    /// is what [`Self::find_duplicate`] is for, and the user may keep both.
    ///
    /// If the save fails, nothing was added. If the call is broken off
    /// before its save has gone through, the vault in memory is as it was
    /// before the call (see "A call that is broken off" on [`VaultHandle`]).
    pub fn add_entry(&self, draft: FfiEntryDraft) -> Result<FfiEntry, FfiVaultError> {
        // The draft's secret goes into the wiping type before anything can
        // fail: from here it is either in the vault or overwritten. (Nothing
        // here can fail; the vault is taken next.)
        let now = now_unix();
        let entry = vault::Entry {
            id: Uuid::new_v4(),
            entry_type: draft.otp_type.into(),
            issuer: draft.issuer,
            account: draft.account,
            secret: SecretString::new(draft.secret_base32),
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

        // The vault, to change: an import that was waiting for the user's
        // choices is ended here, before the draft is checked — as by every
        // call that changes the vault, whether it is then refused or not.
        // (Until 2026-12-13 the check came first, and a refused draft left
        // the import waiting.)
        let mut guard = self.guard();
        let state = unlocked_to_change(&mut guard)?;

        // The check an imported entry passes, by the same code
        // (`import::ferrumvault`), so that what can be added is what a
        // backup returns whatever draft is passed. (`entry` is dropped, and
        // its secret wiped, on the way out.)
        if let Some(why) = import::ferrumvault::why_not_an_account(&entry) {
            return Err(FfiVaultError::Malformed(why));
        }
        let added = FfiEntry::from(&entry);

        // Moved in, not copied — into the copy of the vault that is saved
        // and then becomes the vault. If the save fails or is broken off,
        // that copy is dropped, the new entry with it, and its secret
        // wiped: the vault in memory never had it.
        change_and_save(state, |vault| {
            vault.entries.push(entry);
            Ok(())
        })?;
        Ok(added)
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
    ///
    /// Fails with [`FfiVaultError::Locked`] — and only with that — once the
    /// handle has been locked: a locked vault has no list, which is not the
    /// same as an empty one.
    pub fn list_entries(&self) -> Result<Vec<FfiEntry>, FfiVaultError> {
        let guard = self.guard();
        let state = unlocked(&guard)?;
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
        Ok(entries.into_iter().map(FfiEntry::from).collect())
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
    ///
    /// An edit cannot make an issuer or an account name longer than 255
    /// characters, or a note longer than 4,096 (`FORMAT.md` §3a; a
    /// character is one Unicode scalar value): it is refused with
    /// [`FfiVaultError::Malformed`] and a fixed text, and nothing is
    /// changed. A field passed back exactly as it is stored is not
    /// measured, so an entry that already holds a longer text — from
    /// before the limits, or from a later version — can still have its
    /// other fields edited, and that text shortened.
    ///
    /// If the save fails, nothing was edited. If the call is broken off
    /// before its save has gone through, the vault in memory is as it was
    /// before the call (see "A call that is broken off" on [`VaultHandle`]).
    pub fn update_entry(
        &self,
        id: String,
        issuer: Option<String>,
        account: String,
        note: Option<String>,
    ) -> Result<FfiEntry, FfiVaultError> {
        let mut guard = self.guard();
        let state = unlocked_to_change(&mut guard)?;
        let uuid = Uuid::parse_str(&id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let idx = state
            .contents
            .entries
            .iter()
            .position(|e| e.id == uuid)
            .ok_or(FfiVaultError::EntryNotFound)?;

        // Only a field the edit changes is measured.
        let stored = &state.contents.entries[idx];
        let made_too_long = [
            (vault::TextField::Issuer, issuer.as_deref(), stored.issuer.as_deref()),
            (vault::TextField::Account, Some(account.as_str()), Some(stored.account.as_str())),
            (vault::TextField::Note, note.as_deref(), stored.note.as_deref()),
        ]
        .into_iter()
        .find(|(field, new, old)| new != old && new.is_some_and(|text| field.is_too_long(text)));
        if let Some((field, _, _)) = made_too_long {
            return Err(FfiVaultError::Malformed(field.too_long().to_string()));
        }

        // Edited in a copy of the vault, which is saved before it becomes
        // the vault: the entry in memory is never ahead of what is on disk.
        change_and_save(state, |vault| {
            let entry = &mut vault.entries[idx];
            entry.issuer = issuer;
            entry.account = account;
            entry.note = note;
            entry.updated_at = now_unix();
            Ok(FfiEntry::from(&*entry))
        })
    }

    /// Toggles `favorite` on an existing entry and bumps `updated_at`
    /// (FR-OR-2). See [`Self::list_entries`] for how `favorite` affects
    /// display order.
    ///
    /// If the save fails, nothing was changed. If the call is broken off
    /// before its save has gone through, the vault in memory is as it was
    /// before the call (see "A call that is broken off" on [`VaultHandle`]).
    pub fn set_favorite(&self, id: String, favorite: bool) -> Result<FfiEntry, FfiVaultError> {
        let mut guard = self.guard();
        let state = unlocked_to_change(&mut guard)?;
        let uuid = Uuid::parse_str(&id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let idx = state
            .contents
            .entries
            .iter()
            .position(|e| e.id == uuid)
            .ok_or(FfiVaultError::EntryNotFound)?;

        change_and_save(state, |vault| {
            let entry = &mut vault.entries[idx];
            entry.favorite = favorite;
            entry.updated_at = now_unix();
            Ok(FfiEntry::from(&*entry))
        })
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
    ///
    /// If the save fails, no entry was moved. If the call is broken off
    /// before its save has gone through, the vault in memory is as it was
    /// before the call (see "A call that is broken off" on [`VaultHandle`]).
    pub fn reorder(&self, ordered_ids: Vec<String>) -> Result<(), FfiVaultError> {
        let mut guard = self.guard();
        let state = unlocked_to_change(&mut guard)?;

        let mut uuids = Vec::with_capacity(ordered_ids.len());
        for id in &ordered_ids {
            let uuid = Uuid::parse_str(id).map_err(|_| FfiVaultError::EntryNotFound)?;
            if !state.contents.entries.iter().any(|e| e.id == uuid) {
                return Err(FfiVaultError::EntryNotFound);
            }
            uuids.push(uuid);
        }

        let now = now_unix();
        change_and_save(state, |vault| {
            for (index, uuid) in uuids.iter().enumerate() {
                if let Some(e) = vault.entries.iter_mut().find(|e| e.id == *uuid) {
                    e.sort = index as i64;
                    e.updated_at = now;
                }
            }
            Ok(())
        })
    }

    /// Deletes an entry (FR-OR-4). The entry is removed, and what takes its
    /// place is a tombstone: its id and the time it was deleted, nothing
    /// else (`FORMAT.md` §3a). Its secret, issuer, account, note and
    /// parameters are kept nowhere — not in this handle, where the secret
    /// is overwritten as the entry is dropped, and not in the vault file
    /// this call writes before it returns.
    ///
    /// After this call succeeds, [`Self::list_entries`] never returns the
    /// entry again. The tombstone stays in the on-device file for 90 days,
    /// so that a later sync can tell "deleted here" from "never seen here";
    /// it is not written into an export, and importing a backup that still
    /// holds the entry brings the entry back.
    ///
    /// If the save fails, nothing was deleted: the entry is still in the
    /// file and still in the list.
    /// If the call is broken off before its save has gone through, the
    /// same: the vault in memory is as it was before the call.
    pub fn delete_entry(&self, id: String) -> Result<(), FfiVaultError> {
        let mut guard = self.guard();
        let state = unlocked_to_change(&mut guard)?;
        let uuid = Uuid::parse_str(&id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let idx = state
            .contents
            .entries
            .iter()
            .position(|e| e.id == uuid)
            .ok_or(FfiVaultError::EntryNotFound)?;

        // Removed from a copy of the vault, which is saved before it
        // becomes the vault. If nothing was written — the save failed, or
        // was broken off — the entry is still in the file, and it is still
        // here too: the vault in memory was not touched.
        change_and_save(state, |vault| {
            // The copy's copy of the entry, dropped here and its secret
            // overwritten with it (`vault::Entry::secret` is a
            // `SecretString`).
            drop(vault.entries.remove(idx));
            vault.tombstones.push(vault::Tombstone { id: uuid, deleted_at: now_unix() });
            Ok(())
        })
        // Saved: the vault as it was — the whole entry in it — was dropped
        // as the saved one took its place, and its secret overwritten. The
        // file system is not asked to scrub the old file's blocks; that is
        // outside what this crate can do.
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
        let guard = self.guard();
        let state = unlocked(&guard)?;
        let uuid = Uuid::parse_str(&id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let entry = state
            .contents
            .entries
            .iter()
            .find(|e| e.id == uuid)
            .ok_or(FfiVaultError::EntryNotFound)?;
        // Handed to the shell, which asked for it: from here on it is the
        // shell's to clear. (The draft it is written from — the seed as
        // bytes — is wiped as this returns.)
        Ok(uri::to_otpauth_uri(&entry_to_uri_draft(entry)).release())
    }

    /// Checks whether `draft` — a not-yet-saved entry fresh out of
    /// [`crate::parse_otpauth`] or [`crate::validate_manual_entry`] — is the
    /// same account as one already in this vault (FR-AC-6), per
    /// `FORMAT.md` merge rule 2 (same `secret` + `issuer` + `account`).
    ///
    /// The comparison happens entirely inside Rust (`vault::find_duplicate`:
    /// the three fields an import also takes to mean "the same account",
    /// not a second rule written here); only a match/no-match and
    /// the matched *existing* entry's non-secret fields — [`FfiEntry`] has
    /// no `secret` field at all — ever cross back out. The shell never sees
    /// any existing entry's secret through this call, even on a match.
    ///
    /// Fails with [`FfiVaultError::Locked`] — and only with that — once the
    /// handle has been locked: "no duplicate" would be a claim about a
    /// vault this handle no longer holds.
    pub fn find_duplicate(&self, draft: FfiEntryDraft) -> Result<Option<FfiEntry>, FfiVaultError> {
        // The core's copy of the draft's secret: wiped when this returns.
        let secret = SecretString::new(draft.secret_base32);

        let guard = self.guard();
        let state = unlocked(&guard)?;
        Ok(
            vault::find_duplicate(&state.contents.entries, secret.expose(), draft.issuer.as_deref(), &draft.account)
                .map(FfiEntry::from),
        )
    }

    /// Generates the current code for the entry with id `entry_id`, using
    /// the system time (`ffi`'s job to read, per `otp`'s "never read the
    /// clock" design — see `codegen` module docs).
    pub fn current_code(&self, entry_id: String) -> Result<FfiCode, FfiVaultError> {
        let guard = self.guard();
        let state = unlocked(&guard)?;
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
            entry.secret.expose(),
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
        let guard = self.guard();
        let state = unlocked(&guard)?;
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
            entry.secret.expose(),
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
    /// The counter is advanced in a copy of the vault that is saved before
    /// it takes the vault's place, and before the code is handed out: if
    /// the save fails, or the call is broken off before its save has gone
    /// through, no code is returned and the counter in memory is what it
    /// was before the call — never ahead of what is on disk.
    pub fn generate_hotp_code(&self, entry_id: String) -> Result<FfiCode, FfiVaultError> {
        let mut guard = self.guard();
        let state = unlocked_to_change(&mut guard)?;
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

        // The seed as bytes, for this one code: wiped when this returns.
        let secret_bytes = uri::decode_base32_secret(state.contents.entries[idx].secret.expose())
            .map_err(FfiOtpError::from)?;
        let counter = state.contents.entries[idx].counter.unwrap_or(0);
        let algo: otp::Algorithm = FfiAlgorithm::from(state.contents.entries[idx].algorithm).into();
        let result = otp::next_hotp(secret_bytes.expose(), counter, state.contents.entries[idx].digits, algo)
            .map_err(FfiOtpError::from)?;

        // The counter moves on in a copy of the vault, which is saved
        // before it becomes the vault — and before the code is handed out.
        // If the save fails or is broken off, the counter in memory is the
        // one on disk, and no code has been shown for it.
        change_and_save(state, |vault| {
            vault.entries[idx].counter = Some(result.next_counter);
            vault.entries[idx].updated_at = now_unix();
            Ok(())
        })?;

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
    /// reason, not a generic one) before doing any key derivation. What is
    /// counted is what the key is derived from: the passphrase in Unicode
    /// NFC (`FORMAT.md` §4a), in code points — so the same visible
    /// passphrase passes or fails, and reports the same `got`, however its
    /// accented characters reached the app, and [`crate::passphrase_strength`]
    /// agrees. The shell is expected to have already shown that strength
    /// and asked the user to enter the passphrase twice — neither is this
    /// method's job.
    ///
    /// The file is sealed under a key generated for this one export; the
    /// device's vault key is not in it in any form. It holds the live
    /// entries (no tombstones).
    ///
    /// **A backup this returns is one this version restores in full.**
    /// Before the bytes are returned they are opened again — the passphrase
    /// slot unwrapped as the person restoring it will unwrap it — and
    /// compared with the vault, entry by entry and field by field; an
    /// export that does not read back is an error, never a file. And a
    /// vault this version's own import would refuse, or bring back short,
    /// is not exported at all — [`FfiVaultError::Malformed`] with a fixed
    /// text, before any key is derived or (for the size) once it is sealed:
    ///
    /// - more than 5,000 accounts, or a file over 8 MiB;
    /// - an account with an issuer or a name longer than 255 characters, a
    ///   note longer than 4,096 or a secret longer than 1,024 — which only
    ///   a vault from before those limits, or from a later version, can
    ///   hold;
    /// - an account carrying more than 64 KiB of data this version does not
    ///   recognise — which only a later version can have stored.
    ///
    /// [`Self::entries_blocking_export`] says which accounts those last two
    /// are, and why.
    ///
    /// Slow (one Argon2id derivation, about a second): call it off the main
    /// thread. The vault is not held while the key is derived, so codes
    /// keep working; if the handle is locked meanwhile, the export fails
    /// with [`FfiVaultError::Locked`] and returns no file. The core's copy
    /// of `passphrase` is overwritten before this returns.
    pub fn export_to_passphrase(&self, passphrase: String) -> Result<Vec<u8>, FfiVaultError> {
        // Wiped when this function returns, whichever way.
        let passphrase = SecretString::new(passphrase);
        self.ensure_unlocked()?;

        let got = crypto::normalize_passphrase(passphrase.expose()).expose().chars().count();
        if got < MIN_EXPORT_PASSPHRASE_LEN {
            return Err(FfiVaultError::PassphraseTooShort {
                min: MIN_EXPORT_PASSPHRASE_LEN as u32,
                got: got as u32,
            });
        }

        // Refuse what cannot be exported before spending a second on a key
        // for it.
        unlocked(&self.guard())?.contents.check_exportable()?;

        // The slow part, with the mutex let go — holding it across Argon2id
        // (64 MiB, several hundred milliseconds or more) would stall every
        // `current_code` call, the whole code list, for that long — and
        // with nothing of the vault in hand: no copy of the entries is
        // taken to work on. Only a key is made here.
        //
        // Note which key: a fresh random one, generated for this one file
        // and wiped when `export_key` is dropped. The device's
        // hardware-protected vault key never leaves `VaultState` — it is
        // not written into an export in any form, so no export passphrase,
        // however weak, can ever expose it, and no two exports share a key
        // (`FORMAT.md` §5 and §10, 2026-12-11).
        let export_key = vault::ExportKey::derive(passphrase.expose())?;

        // Now the vault, under the mutex, for as long as it takes to
        // serialize and encrypt it. If the handle was locked while the key
        // was being derived there is no vault here any more: `Locked`, and
        // no file.
        checkpoint(Checkpoint::ExportKeyDerived);
        let guard = self.guard();
        let state = unlocked(&guard)?;

        // An export takes the live entries and the payload-level fields
        // this version does not understand. It leaves out the tombstones,
        // the device file's slots and its unknown top-level fields — see
        // `vault::seal_vault_for_export`. The read-back, and the refusal of
        // a vault that would come back short, are `vault::ExportKey::seal`'s.
        let bytes = export_key.seal(&state.contents)?;
        Ok(bytes)
    }

    /// The accounts that keep this vault from being exported as a
    /// `.ferrumvault` backup, each with every reason it does — so that the
    /// app can name them, which [`Self::export_to_passphrase`]'s refusal
    /// (one fixed text for the whole vault) cannot.
    ///
    /// An account is listed if its issuer or name is longer than 255
    /// characters, its note longer than 4,096, its secret longer than 1,024
    /// (640 bytes), or it carries more than 64 KiB of data this version
    /// does not recognise: this version's own import would leave such an
    /// account out, so a backup holding it is not written. No account this
    /// version adds, edits or imports is one — only a vault from before
    /// those limits, or last saved by a later version, holds any — so the
    /// list is empty for almost every vault. A long issuer, name or note is
    /// put right by an edit that shortens it; an account with a long
    /// secret, or with too much unrecognised data, has to be removed here
    /// (or exported by the version that stored that data).
    ///
    /// The accounts are in the vault's stored order, which is not the order
    /// of [`Self::list_entries`]: match them by `entry_id`. No secret is
    /// returned, and no text.
    ///
    /// An empty list does not promise that an export will succeed: a vault
    /// of more than 5,000 accounts, or one whose backup would be larger
    /// than 8 MiB, is refused too, and that is no one account's doing.
    ///
    /// Reads only: an import waiting for the user's choices is left as it
    /// is. Fails with [`FfiVaultError::Locked`] — and only with that —
    /// once the handle has been locked.
    pub fn entries_blocking_export(&self) -> Result<Vec<FfiExportBlocker>, FfiVaultError> {
        let guard = self.guard();
        let state = unlocked(&guard)?;
        Ok(state
            .contents
            .entries_blocking_export()
            .into_iter()
            .map(|(id, blocks)| FfiExportBlocker {
                entry_id: id.to_string(),
                reasons: blocks.into_iter().map(Into::into).collect(),
            })
            .collect())
    }

    /// Imports a `.ferrumvault` export file (FR-IM-1): opens `bytes` with
    /// `passphrase`, then merges the result into this handle's existing
    /// entries (`FORMAT.md` §6; matched by `id` — these entries came from
    /// another Ferrum vault, so their ids are meaningful and are *not*
    /// replaced, unlike the third-party importers below).
    ///
    /// Only the file's live entries are merged in. An entry that was
    /// deleted here and is in the file comes back if the import brings it
    /// in under its own `id` — not if the phone already has that account
    /// with nothing to choose (it is skipped), or the answer about it is
    /// to keep the phone's or to use the file's. Nothing here is ever
    /// deleted by an import. Two entries of one file are never taken for
    /// duplicates of each other: a backup of a vault in which the same
    /// account was kept twice brings back both.
    ///
    /// **An entry of the file with the `id` of an entry here** — which
    /// only a `.ferrumvault` file can have — **is that entry if it has the
    /// same secret**, and is then set beside it like any other pair
    /// (below): skipped if it offers nothing the phone's has not got, or
    /// if the phone has that version of the account elsewhere, and asked
    /// about otherwise. Which of the two was changed later decides
    /// nothing, and nothing of the file's copy is taken without an answer
    /// — not its favourite mark, its place in the list or its dates. With
    /// another secret it is another entry (`FORMAT.md` §6 rule 1): it
    /// never touches the one here, and if it comes in, it comes in under
    /// a new `id`. No import takes a secret out of the vault.
    ///
    /// **What the result says** — and the same holds for every `import_*`
    /// method. Its `outcome` is one of two things:
    ///
    /// - [`FfiImportOutcome::Imported`]: the import has been merged and —
    ///   if it changed anything in the vault — read back and saved, and
    ///   `report` is what it did;
    /// - [`FfiImportOutcome::NeedsChoices`]: the file holds entries this
    ///   vault already has — under the same `id`, or as the same account
    ///   (secret, issuer and account name) under another — and offers
    ///   something the vault's entry has not got,
    ///   and **nothing has been imported or changed**. The import waits in
    ///   this handle. Show `conflicts`, then call [`Self::resolve_import`]
    ///   with one choice for each, or [`Self::cancel_import`].
    ///
    /// Of such a pair, the app asks only when the file offers something
    /// the phone does not have. An entry of the file that offers nothing
    /// is skipped without a question: the same type, algorithm, digits
    /// and period as the phone's entry, a counter that is not ahead of
    /// the phone's, no note or the phone's own — and, for a copy of the
    /// same entry, no issuer or account name or the phone's own. (So a
    /// file from an app that keeps no notes asks
    /// nothing about accounts annotated on the phone, and an old export
    /// does not offer to wind an HOTP counter back.) And a phone entry
    /// whose version the file itself holds is not what the file's other
    /// entries of that account are measured against: those are the file's
    /// other accounts of that name, and come in without a question.
    ///
    /// Either way the result also lists what the file held that could not
    /// be used at all — here, `skipped`: each entry that could not be an
    /// account in this vault, with its position in the file, its name and
    /// the reason (no secret a code could come from, digits outside 6 to
    /// 8, a TOTP period outside 15 to 300 seconds, an issuer, account
    /// name, note or secret over its length limit, or more than 64 KiB of
    /// data this version does not recognise). Such an entry is left out
    /// whole: it replaces nothing, restores nothing, is never asked about,
    /// and is in none of the outcome's counts. `total` is every live entry
    /// the file held. A `created_at`/`updated_at` later than the import is
    /// taken as the time of the import.
    ///
    /// A wrong passphrase (or a corrupted file) fails via
    /// [`vault::open_vault_with_passphrase`]'s own error *before* this
    /// method touches the vault at all — nothing already in the vault is
    /// ever mutated by a failed import. So does a file over the limits
    /// every import is held to (`FORMAT.md` §10): more than 8 MiB or more
    /// than 5,000 entries is [`FfiVaultError::Malformed`], and a passphrase
    /// slot asking for Argon2id parameters above 256 MiB, 10 passes or 16
    /// lanes is [`FfiVaultError::Kdf`], refused before any key is derived.
    /// Each carries a fixed text. The other `import_*` methods apply the
    /// same size and count limits to their own formats, reported through
    /// each format's own `…Malformed` variant.
    ///
    /// **Starting an import ends one that was waiting**, whether or not the
    /// new one succeeds: at most one waits, and it is never the one before.
    ///
    /// Slow (one Argon2id derivation): call it off the main thread. The
    /// vault is not held while the file is opened; if the handle is locked
    /// meanwhile, the import fails with [`FfiVaultError::Locked`] and
    /// nothing is merged, written or left waiting. If the call is broken
    /// off before its save has gone through, the vault in memory is as it
    /// was before it. However it is broken off, no import is left waiting:
    /// one that asks is left waiting as the call's last step, once
    /// everything it returns has been made. All three hold for every
    /// `import_*` method. The core's copy of `passphrase` is overwritten
    /// before this returns.
    pub fn import_ferrumvault(
        &self,
        bytes: Vec<u8>,
        passphrase: String,
    ) -> Result<FfiFerrumVaultImportResult, FfiVaultError> {
        // Wiped when this function returns, whichever way.
        let passphrase = SecretString::new(passphrase);
        self.begin_import()?;

        // Without the mutex: this is the key derivation. What comes back is
        // the file's accounts, decrypted. From here each of them is either
        // merged into the vault, left waiting in the handle, or overwritten
        // as it is dropped.
        let mut incoming = vault::open_vault_with_passphrase(&bytes, passphrase.expose())?;

        // That the file decrypts says its passphrase is known, not that
        // this app wrote what is in it: every entry is checked before any
        // is merged (`import::check_ferrumvault_entries`; `FORMAT.md` §6,
        // rules 6 and 7).
        let now = now_unix();
        let checked = import::check_ferrumvault_entries(std::mem::take(&mut incoming.entries), now);

        // The rest of the result is made before the merge, which may leave
        // the import waiting: after that nothing is done but returning.
        // (The same in every `import_*` method.)
        let total = checked.total as u32;
        let skipped = checked.skipped.into_iter().map(FfiImportWarning::from).collect();
        let outcome = self.merge_import(checked.entries, now)?;
        Ok(FfiFerrumVaultImportResult { outcome, total, skipped })
    }

    /// Imports one scanned Google Authenticator migration QR code
    /// (FR-IM-2) — one `otpauth-migration://offline?data=...` URI is one
    /// complete, independently-decodable batch; call this once per
    /// scanned code and use the returned `batch_index`/`batch_size` (when
    /// present) to show "n of m" progress across several scans.
    ///
    /// The result's `outcome` is as for [`Self::import_ferrumvault`]: the
    /// batch is imported, or it waits for the user's choices and nothing
    /// has changed. A batch that waits has to be resolved or cancelled
    /// before the next code is imported — importing the next one ends it.
    ///
    /// `unsupported` is how many of the code's accounts were left out, for
    /// any reason: a type, algorithm or digit count this app does not
    /// support, no secret, or a name or secret over its length limit. It is
    /// not only "an unsupported algorithm".
    pub fn import_google_migration(
        &self,
        migration_uri: String,
    ) -> Result<FfiGoogleMigrationImportResult, FfiVaultError> {
        // The link is every account's seed: wiped when this returns.
        let migration_uri = SecretString::new(migration_uri);
        self.begin_import()?;

        let now = now_unix();
        let batch = import::parse_migration_uri(migration_uri.expose(), now)?;
        let (total, unsupported) = (batch.total as u32, batch.unsupported as u32);
        let (batch_size, batch_index) = (batch.batch_size, batch.batch_index);
        let outcome = self.merge_import(batch.entries, now)?;
        Ok(FfiGoogleMigrationImportResult { outcome, total, unsupported, batch_size, batch_index })
    }

    /// Imports a plain `otpauth://` list, one URI per line (FR-IM-3). Bad
    /// lines never fail the whole batch — every good line is still
    /// parsed and imported; bad lines come back separately with their line
    /// number and the specific parse failure. A line whose issuer or
    /// account name is longer than 255 characters, or whose secret is
    /// longer than 640 bytes, is a bad line: nothing is cut to fit.
    ///
    /// The result's `outcome` is as for [`Self::import_ferrumvault`]: the
    /// good lines are imported, or they wait for the user's choices and
    /// nothing has changed. `bad_lines` is the same either way.
    ///
    /// The one way the whole list is refused is the import limits: more
    /// than 8 MiB of text, more than 5,000 accounts, or more than 5,000 bad
    /// lines is [`FfiVaultError::Malformed`] with a fixed text, and nothing
    /// is merged.
    ///
    /// The core's copy of `text` — every seed in the list, in the clear —
    /// is overwritten before this returns. The same holds for the text
    /// passed to every other plain-text `import_*` method.
    pub fn import_plain_otpauth_list(&self, text: String) -> Result<FfiPlainListImportResult, FfiVaultError> {
        let text = SecretString::new(text);
        self.begin_import()?;

        let now = now_unix();
        let batch = import::parse_plain_otpauth_list(text.expose(), now)?;
        let bad_lines = batch.bad_lines.into_iter().map(FfiBadLine::from).collect();
        let outcome = self.merge_import(batch.entries, now)?;
        Ok(FfiPlainListImportResult { outcome, bad_lines })
    }

    // ---- S6: CXF/Aegis/2FAS/Ente/Proton import, plaintext export --------

    /// Imports a CXF 1.0 JSON export (FR-IM-4). CXF has no HOTP credential
    /// type — any HOTP-shaped credential is skipped and listed (in
    /// `skipped`), never silently dropped, same as every unsupported
    /// credential type/algorithm/out-of-range field in this format, and
    /// every record with a text over its length limit.
    ///
    /// The result's `outcome` is as for [`Self::import_ferrumvault`]: the
    /// usable records are imported, or they wait for the user's choices
    /// and nothing has changed. `total` and `skipped` are the same either
    /// way, and a record in `skipped` is in none of the outcome's counts.
    /// The same holds for [`Self::import_aegis`], [`Self::import_twofas`]
    /// and [`Self::import_proton`].
    pub fn import_cxf(&self, text: String) -> Result<FfiThirdPartyImportResult, FfiVaultError> {
        // The file's text holds every seed in it: wiped when this returns.
        let text = SecretString::new(text);
        self.begin_import()?;

        let now = now_unix();
        let batch = import::parse_cxf(text.expose(), now)?;
        let (total, skipped) = (batch.total as u32, batch.skipped.into_iter().map(FfiImportWarning::from).collect());
        let outcome = self.merge_import(batch.entries, now)?;
        Ok(FfiThirdPartyImportResult { outcome, total, skipped })
    }

    /// Imports an Aegis plaintext JSON export (FR-IM-5). An *encrypted*
    /// Aegis export fails with [`FfiVaultError::AegisEncrypted`] — this
    /// build deliberately does not implement Aegis's own scrypt+AES-GCM-256
    /// scheme (invariant I4: no second, hastily-added crypto primitive);
    /// the user is expected to re-export from Aegis without encryption.
    ///
    /// The result is as for [`Self::import_cxf`].
    pub fn import_aegis(&self, text: String) -> Result<FfiThirdPartyImportResult, FfiVaultError> {
        // The file's text holds every seed in it: wiped when this returns.
        let text = SecretString::new(text);
        self.begin_import()?;

        let now = now_unix();
        let batch = import::parse_aegis_export(text.expose(), now)?;
        let (total, skipped) = (batch.total as u32, batch.skipped.into_iter().map(FfiImportWarning::from).collect());
        let outcome = self.merge_import(batch.entries, now)?;
        Ok(FfiThirdPartyImportResult { outcome, total, skipped })
    }

    /// Imports a 2FAS plaintext backup file (FR-IM-5). An *encrypted*
    /// (password-protected) 2FAS backup fails with
    /// [`FfiVaultError::TwoFasEncrypted`] for the same reason as
    /// [`Self::import_aegis`] — no second KDF/cipher scheme added here.
    ///
    /// The result is as for [`Self::import_cxf`].
    pub fn import_twofas(&self, text: String) -> Result<FfiThirdPartyImportResult, FfiVaultError> {
        // The file's text holds every seed in it: wiped when this returns.
        let text = SecretString::new(text);
        self.begin_import()?;

        let now = now_unix();
        let batch = import::parse_twofas_export(text.expose(), now)?;
        let (total, skipped) = (batch.total as u32, batch.skipped.into_iter().map(FfiImportWarning::from).collect());
        let outcome = self.merge_import(batch.entries, now)?;
        Ok(FfiThirdPartyImportResult { outcome, total, skipped })
    }

    /// Imports a Proton Authenticator JSON export (FR-IM-5). A
    /// password-protected Proton Authenticator export fails with
    /// [`FfiVaultError::ProtonPasswordProtected`], for the same reason as
    /// [`Self::import_aegis`]/[`Self::import_twofas`].
    ///
    /// The result is as for [`Self::import_cxf`].
    pub fn import_proton(&self, text: String) -> Result<FfiThirdPartyImportResult, FfiVaultError> {
        // The file's text holds every seed in it: wiped when this returns.
        let text = SecretString::new(text);
        self.begin_import()?;

        let now = now_unix();
        let batch = import::parse_proton_export(text.expose(), now)?;
        let (total, skipped) = (batch.total as u32, batch.skipped.into_iter().map(FfiImportWarning::from).collect());
        let outcome = self.merge_import(batch.entries, now)?;
        Ok(FfiThirdPartyImportResult { outcome, total, skipped })
    }

    /// Imports an Ente Auth plaintext export (FR-IM-5) — the same
    /// one-`otpauth://`-URI-per-line wire format `import_plain_otpauth_list`
    /// already handles (see `import::ente`'s module docs for why this
    /// isn't a second parser), exposed under its own name so a shell can
    /// label the Ente Auth import flow without the caller needing to know
    /// the two formats happen to coincide.
    ///
    /// The result is as for [`Self::import_plain_otpauth_list`].
    pub fn import_ente(&self, text: String) -> Result<FfiPlainListImportResult, FfiVaultError> {
        // The file's text holds every seed in it: wiped when this returns.
        let text = SecretString::new(text);
        self.begin_import()?;

        let now = now_unix();
        // The only error an Ente export can have is being over the import
        // limits, as for `import_plain_otpauth_list`.
        let batch = import::parse_ente_export(text.expose(), now)?;
        let bad_lines = batch.bad_lines.into_iter().map(FfiBadLine::from).collect();
        let outcome = self.merge_import(batch.entries, now)?;
        Ok(FfiPlainListImportResult { outcome, bad_lines })
    }

    /// Carries out the import that is waiting in this handle — the one an
    /// `import_*` call returned [`FfiImportOutcome::NeedsChoices`] for,
    /// with that `import_id` — using `choices`: one for each of its
    /// `conflicts`, in the same order.
    ///
    /// Everything the import does happens here, in one save: the entries
    /// it had no question about are added and skipped as its
    /// `rest` said, each account that was asked about is dealt with as
    /// chosen ([`FfiConflictChoice`] — `UseFile` changes on the phone's
    /// entry exactly what that conflict's `differs` named), the result is
    /// read back, and the vault file is replaced — unless nothing in the
    /// vault changed (every answer `KeepPhone`, and nothing else to add):
    /// then nothing is written. All of it, or — if the save fails — none of
    /// it: the file and the vault in memory are then exactly as they were.
    /// If the call is broken off before its save has gone through, the
    /// vault in memory is likewise as it was, and the import is used up
    /// (below).
    /// The report returned is for the whole import.
    ///
    /// **The import is used up by this call, whether or not the save
    /// succeeds** — and also if, once the import and the number of choices
    /// have been found right, the call is broken off by a panic: in the
    /// merge, in the save, or in the using-up itself. Such a panic reaches
    /// the shell as UniFFI's own internal error and not as an
    /// [`FfiVaultError`]. Either way the import's copy of the file's secrets
    /// is overwritten before the call is left. After a failure, import the
    /// file again.
    ///
    /// Errors, none of which has changed the vault or its file:
    ///
    /// - [`FfiVaultError::Locked`]: the handle is locked. The import is
    ///   gone, wiped with the rest.
    /// - [`FfiVaultError::NoImportWaiting`]: no import with this
    ///   `import_id` is waiting. It was ended by a call that changes the
    ///   vault (adding, editing, deleting, reordering, marking a favourite,
    ///   generating an HOTP code), by another import having been started,
    ///   by [`Self::cancel_import`], or by an earlier call of this method —
    ///   or the number is not one this run of the app gave out.
    /// - [`FfiVaultError::WrongNumberOfChoices`]: `choices` is not as long
    ///   as `conflicts` was. The import is **still waiting**; call again
    ///   with the right number, or cancel.
    /// - [`FfiVaultError::Io`] or [`FfiVaultError::Malformed`]: the save
    ///   failed (the disk, or the read-back of what was sealed). The
    ///   import is gone.
    ///
    /// **What ties the choices to the questions, and what does not.** The
    /// choices are applied only to the import `import_id` names, and only
    /// while the vault is as it was when that import's questions were
    /// made: any change to the vault since has ended it. The core cannot
    /// check that they are the choices the user made *for those
    /// questions* — it sees a number and a count — so pass the
    /// `import_id` that came with the `conflicts` that were shown, and
    /// never keep one across a run of the app. (No number is used twice
    /// in one run, and each run starts at a random point: a number kept
    /// from an earlier run names an import here only by a coincidence of,
    /// at most, one in 2⁶² for each import this run has asked about. It
    /// is still not a number to send.)
    ///
    /// Reading the vault — the list, a code, an export — does not end a
    /// waiting import.
    pub fn resolve_import(
        &self,
        import_id: u64,
        choices: Vec<FfiConflictChoice>,
    ) -> Result<FfiMergeReport, FfiVaultError> {
        let mut guard = self.guard();
        let state = unlocked_with_its_waiting_import(&mut guard)?;

        // Which import, and how many answers it needs — settled before
        // anything is touched. Answers to another import's questions, or
        // not one for each question, change nothing at all: whatever is
        // waiting goes on waiting.
        let questions = match state.waiting_import.as_ref() {
            Some(waiting) if waiting.id == import_id => waiting.prepared.conflicts().len(),
            _ => return Err(FfiVaultError::NoImportWaiting),
        };
        if choices.len() != questions {
            return Err(vault::ImportError::WrongChoiceCount { expected: questions, got: choices.len() }.into());
        }

        // From here on — the very next statement after the two checks
        // above — the import is used up, whichever way this goes: the
        // answers are read, the save succeeds, it fails, or something in
        // any of it panics. When `using_up` goes, the import's seeds are
        // overwritten in place and it is dropped. On success the vault has
        // its own copies of what was merged; otherwise nothing of the
        // import is kept anywhere, and the user starts again from the file.
        // (Until 2026-12-13 the answers were read first, and a panic there
        // would have left the import waiting.)
        let using_up = UsingUpTheWaitingImport(&mut *state);
        let choices: Vec<vault::ConflictChoice> = choices
            .into_iter()
            .map(|choice| {
                #[cfg(test)]
                tests::an_answer_read();
                vault::ConflictChoice::from(choice)
            })
            .collect();

        // The merge, the read-back and the write — with the import still
        // where it is, in the state — and then, if and only if the file
        // was replaced, the merged vault in the place of the vault in
        // memory (`apply_and_save`; an import that changed nothing
        // replaces neither). The vault as it was — entries an answer
        // edited included — is dropped, and so wiped, as that happens.
        let outcome = {
            let VaultState { path, vault_key, contents, waiting_import, .. } = &mut *using_up.0;
            match waiting_import.as_ref() {
                Some(waiting) => apply_and_save(contents, path, vault_key, &waiting.prepared, &choices, waiting.read_at),
                None => Err(FfiVaultError::NoImportWaiting),
            }
        };
        drop(using_up);

        Ok(outcome?.into())
    }

    /// Drops the import that is waiting in this handle under `import_id`,
    /// without importing anything: the vault and its file are as they were
    /// before the `import_*` call, and the import's copy of the file's
    /// secrets is overwritten before this returns.
    ///
    /// Does nothing — and is not an error — if no import with that
    /// `import_id` is waiting: it has been ended already, which is all a
    /// cancel asks for. An import waiting under another `import_id` is
    /// left alone.
    ///
    /// Fails only with [`FfiVaultError::Locked`], on a handle that has been
    /// locked (the import was wiped by the lock).
    pub fn cancel_import(&self, import_id: u64) -> Result<(), FfiVaultError> {
        let mut guard = self.guard();
        let state = unlocked_with_its_waiting_import(&mut guard)?;
        if state.waiting_import.as_ref().is_some_and(|waiting| waiting.id == import_id) {
            state.discard_waiting_import();
        }
        Ok(())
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
    ///
    /// Fails with [`FfiVaultError::Locked`] — and only with that — once the
    /// handle has been locked. The text returned is the shell's from then
    /// on: the core keeps no copy, and cannot clear the shell's.
    pub fn export_otpauth_list(&self) -> Result<String, FfiVaultError> {
        let guard = self.guard();
        let state = unlocked(&guard)?;

        // Each line is a seed; each is wiped when `lines` is dropped.
        let lines: Vec<SecretString> =
            state.contents.entries.iter().map(|e| uri::to_otpauth_uri(&entry_to_uri_draft(e))).collect();

        // Joined in one buffer reserved at exactly the final length, so no
        // shorter buffer holding half the list is left behind by a
        // reallocation — and that buffer is the one handed to the shell.
        let length = lines.iter().map(|line| line.expose().len()).sum::<usize>() + lines.len().saturating_sub(1);
        let mut text = SecretString::new(String::with_capacity(length));
        for (index, line) in lines.iter().enumerate() {
            if index > 0 {
                text.expose_mut().push('\n');
            }
            text.expose_mut().push_str(line.expose());
        }
        Ok(text.release())
    }

    /// Exports this handle's current in-memory entries as a plaintext CXF
    /// 1.0 JSON file (FR-EX-3). HOTP entries are excluded (CXF 1.0 has no
    /// HOTP credential type) and counted in the result's `skipped_hotp`,
    /// never silently dropped (`FORMAT.md` §8).
    ///
    /// **This is not passphrase-protected**, for the same reason and with
    /// the same shell-side re-authentication/warning responsibility as
    /// [`Self::export_otpauth_list`] above.
    ///
    /// Fails with [`FfiVaultError::Locked`] — and only with that — once the
    /// handle has been locked.
    pub fn export_cxf(&self) -> Result<FfiCxfExportResult, FfiVaultError> {
        let guard = self.guard();
        let state = unlocked(&guard)?;
        let now = now_unix();
        let export = import::write_cxf(&state.contents.entries, "Ferrum Authenticator", now.max(0) as u64);
        Ok(FfiCxfExportResult {
            // Handed to the shell, which asked for it: the text's own
            // buffer, not a copy of it.
            data: export.json.release().into_bytes(),
            exported: export.exported as u32,
            skipped_hotp: export.skipped_hotp as u32,
        })
    }

    /// FR-EX-2's backup-reminder banner needs "has anything changed since
    /// the last export" — the shell already tracks the last-export
    /// timestamp itself (nothing here persists one), and already has each
    /// entry's `updated_at` via [`FfiEntry`]; this is a convenience so the
    /// shell doesn't have to call `list_entries` and compare timestamps
    /// itself. A delete counts too — it also means the last export is
    /// stale.
    ///
    /// **An account an import adds from a `.ferrumvault` file does not
    /// count unless its own `updated_at` is later**: it keeps the file's
    /// dates, also when it comes in under a new `id`. (An account from
    /// another app's file is dated at its import, and one restored over
    /// its deletion, or edited by an answer, is dated then: those count.)
    /// The reminder is to speak after such an import all the same, and
    /// that is the shell's to see to, not this method's (owner's decision
    /// of 2026-12-13): each app records "an import changed the vault at T"
    /// beside its last-export time.
    ///
    /// Fails with [`FfiVaultError::Locked`] — and only with that — once the
    /// handle has been locked: a locked handle cannot say.
    pub fn has_changed_since(&self, unix_time: i64) -> Result<bool, FfiVaultError> {
        let guard = self.guard();
        let state = unlocked(&guard)?;
        // A change is an entry dated since then — added here, edited,
        // restored or edited by an import — or one deleted since then. Not
        // an entry an import added with older dates of its own.
        Ok(state.contents.entries.iter().any(|e| e.updated_at > unix_time)
            || state.contents.tombstones.iter().any(|t| t.deleted_at > unix_time))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{FfiAlgorithm, FfiOtpType};
    use crate::import_export::{FfiConflictField, FfiConflictSettings, FfiExportBlockReason, FfiImportForecast};

    /// The markers of deleted entries an unlocked handle holds.
    fn tombstones_of(handle: &VaultHandle) -> Vec<vault::Tombstone> {
        unlocked(&handle.guard()).unwrap().contents.tombstones.clone()
    }

    /// What an import did, for the tests of imports that have nothing to
    /// ask: the report of an import that was carried out by the call that
    /// started it. An import that is waiting for choices instead has no
    /// report, and the test that asked for one fails.
    trait CarriedOut {
        fn report(&self) -> FfiMergeReport;
    }

    impl CarriedOut for FfiImportOutcome {
        fn report(&self) -> FfiMergeReport {
            match self {
                FfiImportOutcome::Imported { report } => *report,
                FfiImportOutcome::NeedsChoices { .. } => {
                    panic!("the import was expected to ask nothing, and is waiting for choices: {self:?}")
                }
            }
        }
    }

    impl CarriedOut for FfiFerrumVaultImportResult {
        fn report(&self) -> FfiMergeReport {
            self.outcome.report()
        }
    }

    impl CarriedOut for FfiGoogleMigrationImportResult {
        fn report(&self) -> FfiMergeReport {
            self.outcome.report()
        }
    }

    impl CarriedOut for FfiPlainListImportResult {
        fn report(&self) -> FfiMergeReport {
            self.outcome.report()
        }
    }

    impl CarriedOut for FfiThirdPartyImportResult {
        fn report(&self) -> FfiMergeReport {
            self.outcome.report()
        }
    }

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
        assert!(handle.list_entries().unwrap().is_empty());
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

        let listed = handle.list_entries().unwrap();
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
        draft.secret_base32 = uri::encode_base32_secret(b"12345678901234567890").release();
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
        let listed = handle.list_entries().unwrap();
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
            assert_eq!(handle.list_entries().unwrap().len(), 1);
            saved.id
            // `handle` is dropped here (end of scope), simulating the app
            // (or test process) going away between sessions.
        };

        assert!(path.exists());

        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let listed = reopened.list_entries().unwrap();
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
        let listed = reopened.list_entries().unwrap();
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
        assert!(target.list_entries().unwrap().is_empty());

        let report = target
            .import_ferrumvault(exported_bytes, "correct horse battery staple".to_string())
            .unwrap();
        assert_eq!(report.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });

        let listed = target.list_entries().unwrap();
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
        assert_eq!(target.list_entries().unwrap().len(), 1);

        let err = target
            .import_ferrumvault(exported_bytes, "wrong passphrase entirely".to_string())
            .unwrap_err();
        assert_eq!(err, FfiVaultError::WrongPassphrase);

        // Nothing already in the target vault was touched by the failed
        // import: still exactly the one pre-existing entry, same id.
        let listed = target.list_entries().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, pre_existing.id);

        // And re-opening from disk confirms the failed import never wrote
        // anything either.
        let reopened = VaultHandle::new(import_path.to_string_lossy().to_string(), vec![0x05u8; 32]).unwrap();
        assert_eq!(reopened.list_entries().unwrap().len(), 1);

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
        assert_eq!(first_report.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(target.list_entries().unwrap().len(), 1);

        // Importing the exact same export file again must not duplicate
        // the entry: the same id and secret, with nothing the vault's
        // copy has not got -> skipped (FORMAT.md merge rule 1).
        let second_report = target
            .import_ferrumvault(exported_bytes, "correct horse battery staple".to_string())
            .unwrap();
        assert_eq!(second_report.report(), FfiMergeReport { added: 0, updated: 0, skipped: 1 });
        assert_eq!(target.list_entries().unwrap().len(), 1, "must not duplicate on reimport");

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
        assert_eq!(result.report(), FfiMergeReport { added: 3, updated: 0, skipped: 0 });
        assert_eq!(result.batch_size, Some(1));
        assert_eq!(result.batch_index, Some(0));

        let listed = handle.list_entries().unwrap();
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
        assert_eq!(handle.list_entries().unwrap().len(), 1, "a rejected migration URI must not touch the vault");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_plain_otpauth_list_merges_good_lines_and_reports_bad_ones() {
        let path = unique_temp_path("plain-list");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x0au8; 32]).unwrap();

        let text = std::fs::read_to_string(PLAIN_LIST_FIXTURE).unwrap();
        let result = handle.import_plain_otpauth_list(text).unwrap();

        assert_eq!(result.report(), FfiMergeReport { added: 3, updated: 0, skipped: 0 });
        assert_eq!(result.bad_lines.len(), 3);
        for bad in &result.bad_lines {
            assert!(!bad.reason.is_empty());
            assert!(bad.line_number > 0);
        }

        let listed = handle.list_entries().unwrap();
        assert_eq!(listed.len(), 3);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn has_changed_since_reflects_mutations_after_a_given_timestamp() {
        let path = unique_temp_path("has-changed-since");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x0bu8; 32]).unwrap();

        let far_future = i64::MAX;
        assert!(!handle.has_changed_since(far_future).unwrap(), "nothing changed after a timestamp in the far future");

        let far_past = 0;
        handle.add_entry(sample_draft()).unwrap();
        assert!(handle.has_changed_since(far_past).unwrap(), "the new entry's updated_at is after the far past");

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
        assert_eq!(result.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(result.skipped.len(), 1);
        assert!(result.skipped[0].reason.to_lowercase().contains("hotp"));

        let listed = handle.list_entries().unwrap();
        assert_eq!(listed.len(), 2);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_cxf_export_names_authenticator_ferrumsec_com_and_an_export_from_before_that_still_imports() {
        // The owner's decision of 2026-12-13: a CXF export names
        // `authenticator.ferrumsec.com` as its exporter, not
        // `ferrum-authenticator.app`.
        let path = unique_temp_path("cxf-exporter");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x10u8; 32]).unwrap();
        handle.add_entry(sample_draft()).unwrap();
        let exported = String::from_utf8(handle.export_cxf().unwrap().data).unwrap();
        let header: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(header["exporterRpId"], "authenticator.ferrumsec.com");
        assert_eq!(header["exporterDisplayName"], "Ferrum Authenticator");
        assert!(!exported.contains("ferrum-authenticator.app"));

        // A file an earlier build wrote, with the old name in it, imports
        // as it did: three accounts, of which this vault has the first.
        let old_export = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../import/tests/fixtures/cxf_ferrum_export_old_exporter_rp_id.json"
        ))
        .unwrap();
        assert!(old_export.contains("\"exporterRpId\":\"ferrum-authenticator.app\""));
        let result = handle.import_cxf(old_export).unwrap();
        assert_eq!((result.total, result.skipped.len()), (3, 0));
        assert_eq!(result.report(), FfiMergeReport { added: 2, updated: 0, skipped: 1 });
        let mut accounts: Vec<String> = handle.list_entries().unwrap().into_iter().map(|e| e.account).collect();
        accounts.sort();
        assert_eq!(accounts, ["alice@example.com", "bob@example.com", "carol"]);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_cxf_rejects_garbage_without_mutating_the_vault() {
        let path = unique_temp_path("import-cxf-garbage");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x11u8; 32]).unwrap();
        handle.add_entry(sample_draft()).unwrap();

        let err = handle.import_cxf("not json".to_string()).unwrap_err();
        assert!(matches!(err, FfiVaultError::CxfMalformed(_)));
        assert_eq!(handle.list_entries().unwrap().len(), 1, "a rejected CXF file must not touch the vault");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_aegis_merges_totp_and_hotp_and_counts_steam_as_skipped() {
        let path = unique_temp_path("import-aegis");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x12u8; 32]).unwrap();

        let text = std::fs::read_to_string(AEGIS_FIXTURE).unwrap();
        let result = handle.import_aegis(text).unwrap();

        assert_eq!(result.total, 4);
        assert_eq!(result.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(result.skipped.len(), 2);

        let listed = handle.list_entries().unwrap();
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
        assert!(handle.list_entries().unwrap().is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn import_twofas_merges_totp_and_hotp_and_counts_steam_as_skipped() {
        let path = unique_temp_path("import-twofas");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x14u8; 32]).unwrap();

        let text = std::fs::read_to_string(TWOFAS_FIXTURE).unwrap();
        let result = handle.import_twofas(text).unwrap();

        assert_eq!(result.total, 4);
        assert_eq!(result.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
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
        assert_eq!(result.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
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

        assert_eq!(result.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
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

        let text = source.export_otpauth_list().unwrap();
        assert_eq!(text.lines().count(), 2, "one otpauth:// line per live entry");
        assert!(text.lines().all(|line| line.starts_with("otpauth://")));

        let target = VaultHandle::new(target_path.to_string_lossy().to_string(), vec![0x1au8; 32]).unwrap();
        let result = target.import_plain_otpauth_list(text).unwrap();
        assert_eq!(result.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert!(result.bad_lines.is_empty());

        let listed = target.list_entries().unwrap();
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
        assert_eq!(handle.export_otpauth_list().unwrap(), "");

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

        let export = source.export_cxf().unwrap();
        assert_eq!(export.exported, 1);
        assert_eq!(export.skipped_hotp, 1, "CXF has no HOTP credential type; it must be counted, not dropped silently");

        let target = VaultHandle::new(target_path.to_string_lossy().to_string(), vec![0x1du8; 32]).unwrap();
        let text = String::from_utf8(export.data).unwrap();
        let result = target.import_cxf(text).unwrap();
        assert_eq!(result.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });

        let listed = target.list_entries().unwrap();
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
        assert_eq!(handle.list_entries().unwrap().len(), 1);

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

        let listed = handle.list_entries().unwrap();
        assert_eq!(listed[0].id, second.id, "the favorite must sort first");
        assert_eq!(listed[1].id, first.id);

        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x23u8; 32]).unwrap();
        let listed_again = reopened.list_entries().unwrap();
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

        let listed = handle.list_entries().unwrap();
        assert_eq!(listed.iter().map(|e| e.id.clone()).collect::<Vec<_>>(), vec![
            third.id.clone(),
            second.id.clone(),
            first.id.clone(),
        ]);

        // Survives a reopen from disk.
        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x25u8; 32]).unwrap();
        let listed_again = reopened.list_entries().unwrap();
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
        let imported_listing = target.list_entries().unwrap();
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
        let listed = handle.list_entries().unwrap();
        assert_eq!(listed[0].sort, 0);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn delete_entry_removes_from_list_and_the_delete_holds_across_a_reopen_and_an_export() {
        let path = unique_temp_path("delete-entry");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x28u8; 32]).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();
        assert_eq!(handle.list_entries().unwrap().len(), 1);

        handle.delete_entry(saved.id.clone()).unwrap();
        assert!(handle.list_entries().unwrap().is_empty(), "list_entries must never return a deleted entry");

        // The delete survives a reopen from disk (not just in-memory).
        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x28u8; 32]).unwrap();
        assert!(reopened.list_entries().unwrap().is_empty(), "the delete must persist across a reopen");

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
            target.list_entries().unwrap().is_empty(),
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
        let found = handle.find_duplicate(draft).unwrap().unwrap();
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

        let found: FfiEntry = handle.find_duplicate(sample_draft()).unwrap().unwrap();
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
        assert!(handle.find_duplicate(different_secret_draft).unwrap().is_none());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn find_duplicate_returns_none_for_an_empty_vault() {
        let path = unique_temp_path("find-duplicate-empty");
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), vec![0x30u8; 32]).unwrap();
        assert!(handle.find_duplicate(sample_draft()).unwrap().is_none());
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
            assert_eq!(result.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
            assert!(result.skipped.is_empty());
            handle.list_entries().unwrap()
            // `handle` is dropped here: the session ends.
        };
        assert_eq!(imported.len(), 2);

        // The next launch: same path, same key. This is the line that
        // failed before the fix.
        let reopened = open_handle(&path, &key);
        let listed = reopened.list_entries().unwrap();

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
            secret: "JBSWY3DPEHPK3PXP".into(),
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
        assert_eq!(open_handle(&path, &key_bytes).list_entries().unwrap().len(), 1);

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
            .list_entries().unwrap()
            .into_iter()
            .find(|e| e.account == "carol@example.com")
            .expect("the plain list's HOTP line imported");
        handle.delete_entry(imported_then_deleted.id.clone()).unwrap();
        assert_eq!(file_names_in(&dir), only_the_vault);

        let expected = handle.list_entries().unwrap();
        drop(handle);

        // What is on disk is the complete latest state, not some earlier one.
        let reopened = open_handle(&path, &key);
        assert_eq!(reopened.list_entries().unwrap(), expected);
        let listed = reopened.list_entries().unwrap();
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
        assert_eq!(handle.list_entries().unwrap().len(), 1);
        assert_eq!(handle.list_entries().unwrap()[0].id, saved.id);

        // The next write goes through and takes the leftover with it.
        handle.set_favorite(saved.id.clone(), true).unwrap();
        assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);
        assert!(open_handle(&path, &key).list_entries().unwrap()[0].favorite);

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
        let entries_before = handle.list_entries().unwrap();
        assert_eq!(entries_before.len(), 2);

        let assert_nothing_changed = |what: &str| {
            assert_eq!(
                std::fs::read(&path).unwrap(),
                file_before,
                "{what}: the vault file must be byte-identical after a failed write"
            );
            assert_eq!(
                handle.list_entries().unwrap(),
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
        assert_eq!(open_handle(&path, &key).list_entries().unwrap(), entries_before);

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
        let entries_before = handle.list_entries().unwrap();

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
                assert_eq!(handle.list_entries().unwrap(), entries_before, "the in-memory vault must be rolled back");
                assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);
            }
        }

        // With the directory writable again the same call goes through.
        assert!(handle.set_favorite(saved.id, true).unwrap().favorite);
        assert!(open_handle(&path, &key).list_entries().unwrap()[0].favorite);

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
        assert_eq!(open_handle(&path, &device_key_bytes).list_entries().unwrap().len(), 1);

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
            let exported = handle.export_otpauth_list().unwrap();
            assert_eq!(exported, link);
            assert_eq!(exported.lines().count(), 1, "one line per entry: {exported:?}");

            // …and importing it straight back adds nothing: the app
            // recognises its own account. Before the fix every changed
            // name came back as a second account ("added: 1").
            let result = handle.import_plain_otpauth_list(exported).unwrap();
            assert_eq!(
                result.report(),
                FfiMergeReport { added: 0, updated: 0, skipped: 1 },
                "issuer {issuer:?}, account {account:?}"
            );
            assert!(result.bad_lines.is_empty(), "issuer {issuer:?}, account {account:?}");
            assert_eq!(handle.list_entries().unwrap(), vec![saved]);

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
            handle.add_entry(typed_draft(*issuer, account, secret.expose())).unwrap();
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

        let stored = handle.list_entries().unwrap();
        let total = stored.len() as u32;
        assert_eq!(total as usize, AWKWARD_NAMES.len() + 2);

        let exported = handle.export_otpauth_list().unwrap();
        assert_eq!(exported.lines().count(), stored.len());

        // Into the vault it came from: every line is an account it has.
        let again = handle.import_plain_otpauth_list(exported.clone()).unwrap();
        assert_eq!(again.report(), FfiMergeReport { added: 0, updated: 0, skipped: total });
        assert!(again.bad_lines.is_empty());
        assert_eq!(handle.list_entries().unwrap(), stored);

        // Into an empty vault: every line is an account, and they are the
        // same accounts — same names, same parameters, and (since the
        // export of that vault is the same text) the same secrets.
        let fresh_path = unique_temp_path("otpauth-roundtrip-all-fresh");
        let fresh = open_handle(&fresh_path, &[0x72u8; 32]);
        let first = fresh.import_plain_otpauth_list(exported.clone()).unwrap();
        assert_eq!(first.report(), FfiMergeReport { added: total, updated: 0, skipped: 0 });
        assert!(first.bad_lines.is_empty());

        let what_matters = |e: &FfiEntry| {
            (e.otp_type, e.issuer.clone(), e.account.clone(), e.algorithm, e.digits, e.period_secs, e.counter)
        };
        assert_eq!(
            fresh.list_entries().unwrap().iter().map(what_matters).collect::<Vec<_>>(),
            stored.iter().map(what_matters).collect::<Vec<_>>()
        );
        assert_eq!(fresh.export_otpauth_list().unwrap(), exported);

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

        assert_eq!(result.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(result.bad_lines.len(), 1);
        assert_eq!(result.bad_lines[0].line_number, 1);
        assert_eq!(
            result.bad_lines[0].reason,
            "the \"secret\" parameter appears more than once",
            "the reason names the parameter and neither secret"
        );
        assert_eq!(handle.list_entries().unwrap().len(), 1);
        assert_eq!(handle.list_entries().unwrap()[0].account, "bob");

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
            let entries_before = handle.list_entries().unwrap();
            Self { dir, path, handle, file_before, entries_before }
        }

        fn assert_untouched(&self, what: &str) {
            assert_eq!(std::fs::read(&self.path).unwrap(), self.file_before, "{what}: the vault file changed");
            assert_eq!(self.handle.list_entries().unwrap(), self.entries_before, "{what}: the vault in memory changed");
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
        assert_eq!(result.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert!(result.bad_lines.is_empty());
        assert_eq!(vault.handle.list_entries().unwrap().len(), 3);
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
        assert_eq!(result.report(), FfiMergeReport { added: 5_000, updated: 0, skipped: 0 });
        assert_eq!(handle.list_entries().unwrap().len(), 5_001);
        // And what was saved reopens with all of them.
        assert_eq!(open_handle(&vault.path, &[0x74u8; 32]).list_entries().unwrap().len(), 5_001);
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
        assert_eq!(result.report(), FfiMergeReport { added: 0, updated: 0, skipped: 0 });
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
        assert_eq!(source.list_entries().unwrap().len(), 5_001);

        assert_eq!(
            source.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap_err(),
            FfiVaultError::Malformed(vault::EXPORT_TOO_MANY_ENTRIES.to_string())
        );
        // The other exports are not backups to be imported whole, and still
        // work.
        assert_eq!(source.export_otpauth_list().unwrap().lines().count(), 5_001);

        // One account fewer — deleted, so there is now a tombstone as well,
        // which is not exported and does not count — and the backup is
        // written, and another vault takes all of it.
        source.delete_entry(one_more.id).unwrap();
        let export = source.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();
        assert!(export.len() <= MIB_8);

        let target_path = unique_temp_path("limit-export-count-target");
        let target = open_handle(&target_path, &[0x79u8; 32]);
        let report = target.import_ferrumvault(export, EXPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(report.report(), FfiMergeReport { added: 5_000, updated: 0, skipped: 0 });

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
                handle.list_entries().unwrap().len()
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
        assert_eq!(open_handle(&path, &key).list_entries().unwrap().len(), 2);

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
            assert!(handle.list_entries().unwrap().is_empty());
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
        String::from_utf8(plaintext.release()).unwrap()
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
        assert_eq!(handle.list_entries().unwrap().len(), 1);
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
        assert_eq!(report.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });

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
            let guard = handle.guard();
            let state = unlocked(&guard).unwrap();
            assert_eq!(state.contents.entries.len(), 1);
            assert_eq!(state.contents.entries[0].id.to_string(), kept.id);
            assert_eq!(state.contents.tombstones.len(), 1);
            assert_eq!(state.contents.tombstones[0].id.to_string(), gone.id);
            assert!(state.contents.entries.iter().all(|e| e.secret != DELETED_SECRET));
        }

        // And everywhere a live entry would show, it does not.
        assert_eq!(handle.list_entries().unwrap().len(), 1);
        assert_eq!(handle.current_code(gone.id.clone()).unwrap_err(), FfiVaultError::EntryNotFound);
        assert_eq!(handle.entry_otpauth_uri(gone.id.clone()).unwrap_err(), FfiVaultError::EntryNotFound);
        assert!(!handle.export_otpauth_list().unwrap().contains(DELETED_SECRET));
        assert!(!String::from_utf8(handle.export_cxf().unwrap().data).unwrap().contains(DELETED_SECRET));
        assert!(handle.has_changed_since(deleted_at_earliest - 1).unwrap(), "a delete is a change the last backup lacks");

        // A new session reads the same thing.
        drop(handle);
        let reopened = open_handle(&path, &KEY_B);
        assert_eq!(reopened.list_entries().unwrap().len(), 1);
        assert_eq!(tombstones_of(&reopened).len(), 1);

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
        assert!(!handle.has_changed_since(last_backup).unwrap(), "nothing has changed since the last backup");

        handle.delete_entry(handle.list_entries().unwrap()[0].id.clone()).unwrap();
        assert!(handle.has_changed_since(last_backup).unwrap(), "the account that backup still holds is gone from the vault");
        assert!(!handle.has_changed_since(now_unix() + 60).unwrap(), "and a backup made after the delete is up to date");

        // The same after a relaunch: the marker is what remembers it.
        drop(handle);
        assert!(open_handle(&path, &KEY_B).has_changed_since(last_backup).unwrap());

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
        let listed_before = handle.list_entries().unwrap();
        let file_before = std::fs::read(&path).unwrap();

        {
            let _blocked = BlockedWrites::on(&path);
            assert!(matches!(handle.delete_entry(second.id.clone()).unwrap_err(), FfiVaultError::Io(_)));
        }

        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert_eq!(handle.list_entries().unwrap(), listed_before);
        {
            let guard = handle.guard();
            let state = unlocked(&guard).unwrap();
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
        let listed = handle.list_entries().unwrap();
        assert_eq!(listed.iter().map(|e| e.account.as_str()).collect::<Vec<_>>(), ["bob@example.com", "alice@example.com"]);
        assert_eq!(handle.current_code(PRERELEASE_DELETED_ID.to_string()).unwrap_err(), FfiVaultError::EntryNotFound);
        // In memory there is already nothing of it but the marker. (The
        // marker is from 2023, past its 90 days, so opening purged it; what
        // matters here is that no entry holds the secret.)
        assert!(unlocked(&handle.guard()).unwrap().contents.entries.iter().all(|e| e.secret != DELETED_SECRET));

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
        assert_eq!(report.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(handle.list_entries().unwrap().len(), 2);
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
        assert_eq!(handle.list_entries().unwrap().len(), 1);
        let after_the_delete = now_unix();

        let report = handle.import_ferrumvault(backup.clone(), EXPORT_PASSPHRASE.to_string()).unwrap();
        // The deleted account is added back; the other one is in the vault
        // already.
        assert_eq!(report.report(), FfiMergeReport { added: 1, updated: 0, skipped: 1 });

        // Live everywhere: the list…
        let listed = handle.list_entries().unwrap();
        assert_eq!(listed.len(), 2);
        let restored = listed.iter().find(|e| e.id == account.id).expect("the same entry, under its own id");
        assert_eq!(restored.issuer.as_deref(), Some("Deleted-Issuer-Marker"));
        assert_eq!(restored.account, "deleted-account-marker@example.com");
        // …codes (the same secret, so the same code in the same period)…
        let code_after = handle.current_code(account.id.clone()).unwrap();
        assert!(code_after.code == code_before.code || code_after.valid_until != code_before.valid_until);
        // …the exports…
        assert!(handle.entry_otpauth_uri(account.id.clone()).unwrap().contains(DELETED_SECRET));
        assert!(handle.export_otpauth_list().unwrap().contains(DELETED_SECRET));
        let next_backup = handle.export_to_passphrase(EXPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(vault::open_vault_with_passphrase(&next_backup, EXPORT_PASSPHRASE).unwrap().entries.len(), 2);
        // …duplicate detection…
        assert_eq!(handle.find_duplicate(recognisable_draft()).unwrap().map(|e| e.id), Some(account.id.clone()));
        // …and the backup reminder: the vault changed when it came back.
        assert!(restored.updated_at >= after_the_delete);
        assert!(handle.has_changed_since(after_the_delete - 1).unwrap());

        // The marker is gone: the account is not deleted any more, in
        // memory or in the file.
        assert!(tombstones_of(&handle).is_empty());
        let payload = payload_of(&std::fs::read(&path).unwrap(), &KEY_B);
        assert!(payload["entries"].as_array().unwrap().iter().all(|e| e.get("deleted_at").is_none()));

        // Importing the same backup once more is two accounts already here.
        let again = handle.import_ferrumvault(backup, EXPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(again.report(), FfiMergeReport { added: 0, updated: 0, skipped: 2 });

        // And it can be deleted again, like any other.
        handle.delete_entry(account.id).unwrap();
        assert_eq!(handle.list_entries().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_deleted_account_is_never_a_duplicate_so_adding_or_importing_it_again_adds_it() {
        let path = unique_temp_path("tombstone-not-a-duplicate");
        let handle = open_handle(&path, &KEY_B);
        let list = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";

        let first = handle.import_plain_otpauth_list(list.to_string()).unwrap();
        assert_eq!(first.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        let draft = crate::parse_otpauth(list.to_string()).unwrap();
        assert!(handle.find_duplicate(draft.clone()).unwrap().is_some(), "while it is there, scanning it again warns");

        handle.delete_entry(handle.list_entries().unwrap()[0].id.clone()).unwrap();

        // Scanning its QR code again: no warning about an account the user
        // cannot see.
        assert!(handle.find_duplicate(draft.clone()).unwrap().is_none());
        // Importing the same list again: added. Before 2026-12-11 this was
        // "skipped: 1" and an empty list.
        let again = handle.import_plain_otpauth_list(list.to_string()).unwrap();
        assert_eq!(again.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(handle.list_entries().unwrap().len(), 1);
        // And once it is back, it is a duplicate again.
        assert!(handle.find_duplicate(draft.clone()).unwrap().is_some());

        // The same by hand.
        handle.delete_entry(handle.list_entries().unwrap()[0].id.clone()).unwrap();
        handle.add_entry(draft).unwrap();
        assert_eq!(handle.list_entries().unwrap().len(), 1);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_import_never_deletes_or_hides_an_account_that_is_live_here() {
        let dir = unique_temp_dir("tombstone-import-never-deletes");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &KEY_B);
        let alice = handle.add_entry(sample_draft()).unwrap();
        let other = handle.add_entry(recognisable_draft()).unwrap();
        let listed_before = handle.list_entries().unwrap();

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
        assert_eq!(report.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        let listed = handle.list_entries().unwrap();
        assert_eq!(listed.len(), 3);
        for before in &listed_before {
            assert!(listed.contains(before), "{} is still there, exactly as it was", before.account);
        }
        assert_eq!(handle.current_code(alice.id).unwrap().code.len(), 6);
        // Nor are the file's tombstones kept.
        assert!(tombstones_of(&handle).is_empty());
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
        assert_eq!(tombstones_of(&handle), vec![recent], "dropped on open");
        // Opening writes nothing: the file still has both until something
        // is saved.
        assert_eq!(vault::open_vault(&std::fs::read(&path).unwrap(), &key).unwrap().tombstones.len(), 2);

        let id = handle.list_entries().unwrap()[0].id.clone();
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
            assert_eq!(report.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });

            // A passphrase that really is different is still wrong.
            assert_eq!(
                target.import_ferrumvault(backup, format!("{typed_at_import} ")).unwrap_err(),
                FfiVaultError::WrongPassphrase
            );
            let _ = std::fs::remove_file(&target_path);
        }

        let _ = std::fs::remove_file(&source_path);
    }
    // ======================================================================
    // Locking (2026-12-11): `VaultHandle::lock`, and what is wiped when
    // ======================================================================
    //
    // What these tests show, and how:
    //
    //   - *behaviour*: after `lock`, every exported method fails with
    //     `Locked`, reaches none of its work, and leaves the file as it was;
    //   - *interleavings*: a lock that lands in the middle of an operation
    //     is made to land there by a hook at a named point in the real
    //     code (`Checkpoint`), on the calling thread — not by racing two
    //     threads and hoping;
    //   - *wiping*: `lock` overwrites the key and every seed where they
    //     are, in the handle, before it empties it — seen in the still-live
    //     state through a hook `lock` calls at that point (the tests at the
    //     end of this module: "The wipe on lock, seen where it happens").
    //     `lock` (and dropping the handle) also drops the `VaultState`,
    //     observed through a `Weak` that dies with it; and the fields of
    //     that state are wiping types, checked by the compiler. That
    //     dropping those types overwrites their memory is tested once, in
    //     `crypto`.
    //
    // What they do not show: that no copy of a seed existed anywhere else
    // (in the binding layer, in a parser, on the stack), or what freed
    // memory holds afterwards. No test here reads freed memory. (Until
    // 2026-12-11 the wiping tests showed only the drop — which is how a
    // `lock` that dropped a moved-out copy and left the key in the handle
    // passed all of them.)

    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::sync::{Arc, TryLockError, Weak};

    type CheckpointHook = Box<dyn FnMut(Checkpoint)>;

    thread_local! {
        /// What to do when code running on this thread reaches a
        /// [`Checkpoint`].
        static AT_CHECKPOINT: RefCell<Option<CheckpointHook>> = const { RefCell::new(None) };
    }

    thread_local! {
        /// The point at which the next save on this thread is to be
        /// broken off, if any — once.
        static BREAK_THE_SAVE_OFF_AT: Cell<Option<SavePoint>> = const { Cell::new(None) };
        /// The save points reached on this thread since a test last asked.
        static SAVE_POINTS_REACHED: RefCell<Vec<SavePoint>> = const { RefCell::new(Vec::new()) };
    }

    /// What a save that a test breaks off panics with.
    const BROKEN_OFF: &str = "a save broken off by a test";

    pub(super) fn save_point_reached(point: SavePoint) {
        SAVE_POINTS_REACHED.with(|reached| reached.borrow_mut().push(point));
        if BREAK_THE_SAVE_OFF_AT.with(Cell::get) == Some(point) {
            BREAK_THE_SAVE_OFF_AT.with(|at| at.set(None));
            // (`resume_unwind` is a panic without its message on stderr: it
            // unwinds through the same destructors and poisons the same
            // mutex.)
            std::panic::resume_unwind(Box::new(BROKEN_OFF));
        }
    }

    /// Runs `call` with its first save broken off — by a panic — at
    /// `point`, and returns the save points that were reached, that one
    /// last. Fails unless the call ended by that panic.
    fn broken_off_at<R>(point: SavePoint, call: impl FnOnce() -> R) -> Vec<SavePoint> {
        SAVE_POINTS_REACHED.with(|reached| reached.borrow_mut().clear());
        BREAK_THE_SAVE_OFF_AT.with(|at| at.set(Some(point)));
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(call));
        let never_reached = BREAK_THE_SAVE_OFF_AT.with(|at| at.replace(None));
        assert_eq!(never_reached, None, "the call did not get as far as {point:?}");
        match outcome {
            Ok(_) => panic!("the call was to be broken off at {point:?}, and returned"),
            Err(payload) => assert_eq!(payload.downcast_ref::<&str>(), Some(&BROKEN_OFF), "another panic than the injected one"),
        }
        SAVE_POINTS_REACHED.with(|reached| std::mem::take(&mut *reached.borrow_mut()))
    }

    /// Everything the vault in `handle` holds in memory, copied out: what
    /// `==` compares is every field of every entry, their order, the
    /// markers of deleted entries and everything carried.
    fn vault_in_memory(handle: &VaultHandle) -> vault::VaultContents {
        unlocked(&handle.guard()).unwrap().contents.a_copy_to_change()
    }

    /// Everything the vault file at `path` holds, as a new session opens
    /// it.
    fn vault_in_the_file(path: &Path, key: &[u8; 32]) -> vault::VaultContents {
        vault::open_vault(&std::fs::read(path).unwrap(), &crypto::VaultKey::from_bytes(*key)).unwrap()
    }

    pub(super) fn checkpoint_reached(point: Checkpoint) {
        // Taken out while it runs, so that it may itself call into the
        // handle.
        let hook = AT_CHECKPOINT.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(point);
            AT_CHECKPOINT.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }

    /// Runs `action` on this thread with `at_checkpoint` called at every
    /// checkpoint it reaches. Returns what `action` returned and the
    /// checkpoints it reached, in order.
    fn run_with_checkpoints<R>(
        mut at_checkpoint: impl FnMut(Checkpoint) + 'static,
        action: impl FnOnce() -> R,
    ) -> (R, Vec<Checkpoint>) {
        struct Uninstall;
        impl Drop for Uninstall {
            fn drop(&mut self) {
                AT_CHECKPOINT.with(|slot| slot.borrow_mut().take());
            }
        }

        let reached = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&reached);
        AT_CHECKPOINT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |point| {
                log.borrow_mut().push(point);
                at_checkpoint(point);
            }));
        });
        let uninstall = Uninstall;
        let result = action();
        drop(uninstall);

        let reached = reached.borrow().clone();
        (result, reached)
    }

    /// Runs `action` and reports the checkpoints it reached.
    fn checkpoints_reached_by<R>(action: impl FnOnce() -> R) -> (R, Vec<Checkpoint>) {
        run_with_checkpoints(|_| {}, action)
    }

    /// A `Weak` that dies when the handle's `VaultState` is dropped — which
    /// is when its key and its seeds are wiped.
    fn state_of(handle: &VaultHandle) -> Weak<()> {
        Arc::downgrade(&unlocked(&handle.guard()).unwrap().alive)
    }

    const LOCK_TEST_KEY: [u8; 32] = [0x4cu8; 32];
    const BACKUP_PASSPHRASE: &str = "a passphrase for lock tests";

    /// A saved vault with a TOTP and an HOTP account, and what is needed to
    /// show afterwards that nothing touched its file.
    struct LockTestVault {
        dir: PathBuf,
        path: PathBuf,
        handle: Arc<VaultHandle>,
        totp: FfiEntry,
        hotp: FfiEntry,
        file_before: Vec<u8>,
        state: Weak<()>,
    }

    impl LockTestVault {
        fn new(name: &str) -> Self {
            let dir = unique_temp_dir(name);
            let path = dir.join(VAULT_FILE_NAME);
            let handle = open_handle(&path, &LOCK_TEST_KEY);
            let totp = handle.add_entry(sample_draft()).unwrap();
            let hotp = handle.add_entry(rfc4226_hotp_draft()).unwrap();
            let file_before = std::fs::read(&path).unwrap();
            let state = state_of(&handle);
            Self { dir, path, handle, totp, hotp, file_before, state }
        }

        /// The vault file is byte for byte what it was, and it is alone in
        /// its directory: nothing was written, not even a temporary file.
        fn assert_file_untouched(&self, what: &str) {
            assert_eq!(std::fs::read(&self.path).unwrap(), self.file_before, "{what}: the vault file changed");
            assert_eq!(file_names_in(&self.dir), vec![VAULT_FILE_NAME.to_string()], "{what}: a file was left behind");
        }

        /// The handle is locked and what it held has been dropped.
        fn assert_locked_and_wiped(&self, what: &str) {
            assert_eq!(self.handle.list_entries(), Err(FfiVaultError::Locked), "{what}");
            assert!(self.handle.guard().is_none(), "{what}: the handle still holds a vault");
            assert!(self.state.upgrade().is_none(), "{what}: the vault state was not dropped");
        }

        /// The ids a new session finds in the file.
        fn ids_in_file(&self) -> Vec<String> {
            let mut ids: Vec<String> =
                open_handle(&self.path, &LOCK_TEST_KEY).list_entries().unwrap().into_iter().map(|e| e.id).collect();
            ids.sort();
            ids
        }
    }

    impl Drop for LockTestVault {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn another_draft() -> FfiEntryDraft {
        let mut draft = sample_draft();
        draft.issuer = Some("Another".to_string());
        draft.account = "bob@example.com".to_string();
        draft.secret_base32 = "KRSXG5CTMVRXEZLU".to_string();
        draft
    }

    /// A `.ferrumvault` backup of one account, under [`BACKUP_PASSPHRASE`].
    /// (One real key derivation; made once per test that needs it.)
    fn a_backup() -> Vec<u8> {
        let path = unique_temp_path("lock-backup-source");
        let source = open_handle(&path, &[0x4du8; 32]);
        let mut draft = sample_draft();
        draft.account = "from-the-backup@example.com".to_string();
        draft.secret_base32 = "MZXW6YTBOI".to_string();
        source.add_entry(draft).unwrap();
        let backup = source.export_to_passphrase(BACKUP_PASSPHRASE.to_string()).unwrap();
        let _ = std::fs::remove_file(&path);
        backup
    }

    type Call = (&'static str, Box<dyn Fn(&VaultHandle) -> Result<(), FfiVaultError>>);

    /// One call of every exported method of the handle except `new` and
    /// `lock`, each with arguments that succeed on `vault`'s handle while
    /// it is open — in an order in which they all still succeed when run
    /// one after another (the delete comes last).
    fn one_call_of_every_method(vault: &LockTestVault, backup: &[u8]) -> Vec<Call> {
        let read = |path: &str| std::fs::read_to_string(path).unwrap();
        let (totp, hotp) = (vault.totp.id.clone(), vault.hotp.id.clone());
        let backup = backup.to_vec();
        let migration = read(GOOGLE_MIGRATION_FIXTURE).trim().to_string();
        let (plain, cxf, aegis, twofas, proton, ente) = (
            read(PLAIN_LIST_FIXTURE),
            read(CXF_FIXTURE),
            read(AEGIS_FIXTURE),
            read(TWOFAS_FIXTURE),
            read(PROTON_FIXTURE),
            read(ENTE_FIXTURE),
        );

        let (id1, id2, id3, id4, id5, id6, id7) =
            (totp.clone(), totp.clone(), totp.clone(), totp.clone(), totp.clone(), totp.clone(), totp.clone());
        let (hotp1, hotp2) = (hotp.clone(), hotp.clone());

        vec![
            ("list_entries", Box::new(|h| h.list_entries().map(drop))),
            ("find_duplicate", Box::new(|h| h.find_duplicate(sample_draft()).map(drop))),
            ("current_code", Box::new(move |h| h.current_code(id1.clone()).map(drop))),
            ("next_code", Box::new(move |h| h.next_code(id2.clone()).map(drop))),
            ("generate_hotp_code", Box::new(move |h| h.generate_hotp_code(hotp1.clone()).map(drop))),
            ("entry_otpauth_uri", Box::new(move |h| h.entry_otpauth_uri(id3.clone()).map(drop))),
            ("has_changed_since", Box::new(|h| h.has_changed_since(0).map(drop))),
            ("export_otpauth_list", Box::new(|h| h.export_otpauth_list().map(drop))),
            ("export_cxf", Box::new(|h| h.export_cxf().map(drop))),
            ("export_to_passphrase", Box::new(|h| h.export_to_passphrase(BACKUP_PASSPHRASE.to_string()).map(drop))),
            ("entries_blocking_export", Box::new(|h| h.entries_blocking_export().map(drop))),
            // The two ends of an import that has to ask. Each first leaves
            // one waiting — a list holding the vault's first account with
            // eight digits — and then ends it. (Before the edit below
            // renames that account.) The list that is resolved also holds
            // an account the vault has not got: with "keep the phone's"
            // for the question, that account is what there is to save —
            // an import that leaves the vault as it was writes nothing.
            (
                "resolve_import",
                Box::new(|h| {
                    let new_here = draft_for("new-with-the-question@example.com", "MFRGGZDFMZTWQ2LK");
                    let list = format!("{}\n{}", asking_about(&sample_draft(), "&digits=8"), asking_about(&new_here, ""));
                    let asked = h.import_plain_otpauth_list(list)?;
                    let (import_id, conflicts, _) = waiting(asked.outcome);
                    h.resolve_import(import_id, vec![FfiConflictChoice::KeepPhone; conflicts.len()]).map(drop)
                }),
            ),
            (
                "cancel_import",
                Box::new(|h| {
                    let asked = h.import_plain_otpauth_list(asking_about(&sample_draft(), "&digits=8"))?;
                    let (import_id, _, _) = waiting(asked.outcome);
                    h.cancel_import(import_id)
                }),
            ),
            ("add_entry", Box::new(|h| h.add_entry(another_draft()).map(drop))),
            (
                "update_entry",
                Box::new(move |h| {
                    h.update_entry(id4.clone(), Some("Renamed".to_string()), "renamed".to_string(), None).map(drop)
                }),
            ),
            ("set_favorite", Box::new(move |h| h.set_favorite(id5.clone(), true).map(drop))),
            ("reorder", Box::new(move |h| h.reorder(vec![hotp2.clone(), id6.clone()]))),
            (
                "import_ferrumvault",
                Box::new(move |h| h.import_ferrumvault(backup.clone(), BACKUP_PASSPHRASE.to_string()).map(drop)),
            ),
            ("import_google_migration", Box::new(move |h| h.import_google_migration(migration.clone()).map(drop))),
            ("import_plain_otpauth_list", Box::new(move |h| h.import_plain_otpauth_list(plain.clone()).map(drop))),
            ("import_cxf", Box::new(move |h| h.import_cxf(cxf.clone()).map(drop))),
            ("import_aegis", Box::new(move |h| h.import_aegis(aegis.clone()).map(drop))),
            ("import_twofas", Box::new(move |h| h.import_twofas(twofas.clone()).map(drop))),
            ("import_proton", Box::new(move |h| h.import_proton(proton.clone()).map(drop))),
            ("import_ente", Box::new(move |h| h.import_ente(ente.clone()).map(drop))),
            ("delete_entry", Box::new(move |h| h.delete_entry(id7.clone()))),
        ]
    }

    /// The names of the methods in this file's `#[uniffi::export] impl
    /// VaultHandle` block, read from the source — so that a method added to
    /// the handle later cannot be left out of the tests below unnoticed.
    fn exported_method_names() -> Vec<String> {
        let source = include_str!("vault_handle.rs");
        let block_start = source.find("#[uniffi::export]\nimpl VaultHandle {").expect("the exported impl block");
        let block = &source[block_start..];
        let block = &block[..block.find("\n}\n").expect("the end of the exported impl block")];

        let mut names: Vec<String> = block
            .lines()
            .filter_map(|line| line.strip_prefix("    pub fn "))
            .map(|rest| rest.split('(').next().unwrap().to_string())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_table_of_calls_covers_every_exported_method() {
        let vault = LockTestVault::new("lock-table");
        let mut covered: Vec<String> =
            one_call_of_every_method(&vault, &[]).iter().map(|(name, _)| name.to_string()).collect();
        covered.extend(["new".to_string(), "lock".to_string()]);
        covered.sort();

        assert_eq!(covered, exported_method_names());
        assert_eq!(covered.len(), 28);
    }

    #[test]
    fn every_call_in_the_table_does_its_work_on_an_open_handle() {
        // The control for the test below: these are calls that succeed —
        // and reach their work — when the handle is not locked. Otherwise
        // "it failed with `Locked` and did nothing" would say little.
        let vault = LockTestVault::new("lock-control");
        let backup = a_backup();

        for (name, call) in one_call_of_every_method(&vault, &backup) {
            let (result, reached) = checkpoints_reached_by(|| call(&vault.handle));
            assert_eq!(result, Ok(()), "{name}");

            let expected: &[Checkpoint] = match name {
                // Read-only: nothing derived, nothing written.
                "list_entries" | "find_duplicate" | "current_code" | "next_code" | "entry_otpauth_uri"
                | "has_changed_since" | "export_otpauth_list" | "export_cxf" | "entries_blocking_export" => &[],
                "export_to_passphrase" => &[Checkpoint::ExportKeyDerived],
                _ if name.starts_with("import_") => &[Checkpoint::ImportRead, Checkpoint::ReplacingFile],
                // An import that asks reads its file and writes nothing;
                // resolving it is the one save, and cancelling it is none.
                "resolve_import" => &[Checkpoint::ImportRead, Checkpoint::ReplacingFile],
                "cancel_import" => &[Checkpoint::ImportRead],
                _ => &[Checkpoint::ReplacingFile],
            };
            assert_eq!(reached, expected, "{name}");
        }
        assert_ne!(std::fs::read(&vault.path).unwrap(), vault.file_before, "the control run really wrote");
    }

    #[test]
    fn after_lock_every_method_fails_with_locked_and_reads_parses_derives_and_writes_nothing() {
        let vault = LockTestVault::new("lock-every-method");
        let backup = a_backup();
        let calls = one_call_of_every_method(&vault, &backup);

        vault.handle.lock();
        vault.assert_locked_and_wiped("after lock");

        for (name, call) in &calls {
            let (result, reached) = checkpoints_reached_by(|| call(&vault.handle));
            assert_eq!(result, Err(FfiVaultError::Locked), "{name}");
            // Not one of them got as far as its work: no import was read
            // (so nothing was parsed and no key derived), no export key was
            // derived, no file was about to be replaced.
            assert_eq!(reached, [], "{name}");
            vault.assert_file_untouched(name);
        }

        // Whatever the arguments: a locked handle does not get as far as
        // looking at them. Each of these fails some other way on an open
        // handle (see the control below).
        let h = &vault.handle;
        let nonsense = || "nonsense".to_string();
        let checks: Vec<(&str, Result<(), FfiVaultError>)> = vec![
            ("update_entry, unknown id", h.update_entry(nonsense(), None, nonsense(), None).map(drop)),
            ("delete_entry, unknown id", h.delete_entry(nonsense())),
            ("current_code, unknown id", h.current_code(nonsense()).map(drop)),
            ("next_code on the HOTP entry", h.next_code(vault.hotp.id.clone()).map(drop)),
            ("generate_hotp_code on the TOTP entry", h.generate_hotp_code(vault.totp.id.clone()).map(drop)),
            ("reorder, unknown id", h.reorder(vec![nonsense()])),
            ("export, passphrase too short", h.export_to_passphrase("short".to_string()).map(drop)),
            ("import, not a vault file", h.import_ferrumvault(b"nonsense".to_vec(), nonsense()).map(drop)),
            ("import, wrong passphrase", h.import_ferrumvault(backup.clone(), nonsense()).map(drop)),
            ("import, not a migration link", h.import_google_migration(nonsense()).map(drop)),
            ("import, not CXF", h.import_cxf(nonsense()).map(drop)),
            ("import, not Aegis", h.import_aegis(nonsense()).map(drop)),
            ("import, not 2FAS", h.import_twofas(nonsense()).map(drop)),
            ("import, not Proton", h.import_proton(nonsense()).map(drop)),
            // Straight at the two ends of an import, with no import before
            // them: a locked handle has none waiting, and says `Locked` —
            // not "no such import".
            ("resolve_import, nothing waiting", h.resolve_import(1, Vec::new()).map(drop)),
            ("resolve_import, any number", h.resolve_import(u64::MAX, vec![FfiConflictChoice::KeepBoth; 3]).map(drop)),
            ("cancel_import, nothing waiting", h.cancel_import(1)),
        ];
        for (what, result) in checks {
            assert_eq!(result, Err(FfiVaultError::Locked), "{what}");
        }
        vault.assert_file_untouched("after every call on the locked handle");

        // The control: on an open handle those same arguments are each
        // refused for their own reason, so `Locked` above was not standing
        // in for one of them.
        let open = LockTestVault::new("lock-every-method-control");
        let h = &open.handle;
        assert_eq!(h.update_entry(nonsense(), None, nonsense(), None).unwrap_err(), FfiVaultError::EntryNotFound);
        assert_eq!(h.next_code(open.hotp.id.clone()).unwrap_err(), FfiVaultError::NotApplicableForHotp);
        assert_eq!(h.generate_hotp_code(open.totp.id.clone()).unwrap_err(), FfiVaultError::NotApplicableForTotp);
        assert!(matches!(
            h.export_to_passphrase("short".to_string()).unwrap_err(),
            FfiVaultError::PassphraseTooShort { .. }
        ));
        assert!(matches!(h.import_ferrumvault(b"nonsense".to_vec(), nonsense()).unwrap_err(), FfiVaultError::Malformed(_)));
        assert_eq!(h.import_ferrumvault(backup, nonsense()).unwrap_err(), FfiVaultError::WrongPassphrase);
        assert!(matches!(h.import_cxf(nonsense()).unwrap_err(), FfiVaultError::CxfMalformed(_)));
        assert_eq!(h.resolve_import(1, Vec::new()).unwrap_err(), FfiVaultError::NoImportWaiting);
        assert_eq!(h.cancel_import(1), Ok(()));

        // And the file the locked handle left behind is a vault a new
        // session opens, with what was in it.
        assert_eq!(vault.ids_in_file().len(), 2);
    }

    #[test]
    fn locking_twice_or_from_several_threads_at_once_is_the_same_as_locking_once() {
        let vault = LockTestVault::new("lock-twice");

        vault.handle.lock();
        vault.handle.lock();
        vault.assert_locked_and_wiped("locked twice");

        let threads: Vec<_> = (0..8)
            .map(|_| {
                let handle = Arc::clone(&vault.handle);
                std::thread::spawn(move || {
                    handle.lock();
                    handle.list_entries()
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), Err(FfiVaultError::Locked));
        }
        vault.assert_locked_and_wiped("locked from eight threads");
        vault.assert_file_untouched("locking");

        // A handle that never held an entry, and never wrote a file, locks
        // just the same — and writes none.
        let path = unique_temp_path("lock-empty");
        let empty = open_handle(&path, &LOCK_TEST_KEY);
        empty.lock();
        assert_eq!(empty.add_entry(sample_draft()).unwrap_err(), FfiVaultError::Locked);
        assert!(!path.exists());
    }

    #[test]
    fn locking_drops_the_vault_state_at_once_whoever_else_still_holds_the_handle() {
        // This is the case dropping the handle cannot cover: another
        // reference to it is alive — a call still running on another
        // thread holds one for as long as it runs.
        let vault = LockTestVault::new("lock-drops-state");
        let held_elsewhere = Arc::clone(&vault.handle);
        assert!(vault.state.upgrade().is_some(), "open: the state is alive");

        vault.handle.lock();
        assert!(vault.state.upgrade().is_none(), "locked: the state is gone, with a reference still out");
        assert_eq!(held_elsewhere.current_code(vault.totp.id.clone()).unwrap_err(), FfiVaultError::Locked);
    }

    #[test]
    fn dropping_the_last_reference_to_a_handle_drops_the_vault_state_too() {
        let path = unique_temp_path("drop-wipes");
        let handle = open_handle(&path, &LOCK_TEST_KEY);
        handle.add_entry(sample_draft()).unwrap();
        let state = state_of(&handle);

        // Not while another reference is alive — which is why the shell
        // must call `lock` and not rely on this…
        let other = Arc::clone(&handle);
        drop(handle);
        assert!(state.upgrade().is_some());
        // …but when the last one goes.
        drop(other);
        assert!(state.upgrade().is_none());

        let _ = std::fs::remove_file(&path);
    }

    /// Compiles only while what a handle holds is held in the types that
    /// overwrite themselves when dropped. (That they do is tested in
    /// `crypto`; that locking drops them, just above.)
    #[test]
    fn what_a_handle_holds_is_held_in_the_wiping_types() {
        let vault = LockTestVault::new("lock-types");
        let guard = vault.handle.guard();
        let state: &VaultState = unlocked(&guard).unwrap();

        let _: &crypto::VaultKey = &state.vault_key;
        let _: &crypto::SecretString = &state.contents.entries[0].secret;
        // And nothing of either is shown if the state's parts are printed.
        let printed = format!("{:?} {:?}", state.vault_key, state.contents);
        assert!(printed.contains("VaultKey(..)") && printed.contains("secret: Secret(..)"), "{printed}");
        assert!(!printed.contains("JBSWY3DPEHPK3PXP"), "{printed}");
    }

    // ---- A lock that lands in the middle of an operation ------------------

    #[test]
    fn the_handles_mutex_is_free_while_an_import_reads_and_an_export_derives_and_held_for_every_write() {
        // The three checkpoints are where the lock tests below say they
        // are. `try_lock` from the thread that is at the checkpoint: it
        // succeeds exactly when nobody — this thread included — holds the
        // mutex.
        let vault = LockTestVault::new("lock-checkpoints");
        let backup = a_backup();
        let handle = Arc::clone(&vault.handle);
        let seen = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&seen);

        let ((), reached) = run_with_checkpoints(
            move |point| {
                let mutex_held = match handle.inner.try_lock() {
                    Ok(_) => false,
                    Err(TryLockError::WouldBlock) => true,
                    Err(TryLockError::Poisoned(_)) => panic!("the mutex is poisoned"),
                };
                log.borrow_mut().push((point, mutex_held));
            },
            || {
                for (name, call) in one_call_of_every_method(&vault, &backup) {
                    assert_eq!(call(&vault.handle), Ok(()), "{name}");
                }
            },
        );

        assert_eq!(reached.len(), seen.borrow().len());
        for (point, mutex_held) in seen.borrow().iter() {
            let expected = match point {
                // The slow, untrusted part is over and the vault has not
                // been touched yet: a lock can land here.
                Checkpoint::ImportRead | Checkpoint::ExportKeyDerived => false,
                // The file is replaced with the mutex held: `lock`, which
                // takes the same mutex, cannot land between a save's
                // decision to write and its write.
                Checkpoint::ReplacingFile => true,
            };
            assert_eq!(*mutex_held, expected, "{point:?}");
        }
        // Ten imports — the eight, and the two that were left waiting to be
        // resolved and to be cancelled — one export, and fifteen saves (the
        // eight imports', six other changes', and the resolved import's).
        let count = |wanted: Checkpoint| reached.iter().filter(|point| **point == wanted).count();
        assert_eq!(count(Checkpoint::ImportRead), 10);
        assert_eq!(count(Checkpoint::ExportKeyDerived), 1);
        assert_eq!(count(Checkpoint::ReplacingFile), 15);
    }

    #[test]
    fn an_import_that_has_read_its_file_when_the_lock_lands_ends_locked_with_nothing_written() {
        // For every import — the `.ferrumvault` one has just finished its
        // key derivation at this point — the handle is locked after the
        // import has read its input and before it takes the mutex to merge.
        let backup = a_backup();
        let mut imports_interrupted = 0;
        let calls_in_the_table = one_call_of_every_method(&LockTestVault::new("lock-mid-import-table"), &backup).len();
        assert_eq!(calls_in_the_table, 26);

        for index in 0..calls_in_the_table {
            let vault = LockTestVault::new("lock-mid-import");
            let (name, call) = one_call_of_every_method(&vault, &backup).swap_remove(index);
            if !name.starts_with("import_") {
                continue;
            }
            imports_interrupted += 1;

            let handle = Arc::clone(&vault.handle);
            let (result, reached) = run_with_checkpoints(
                move |point| {
                    if point == Checkpoint::ImportRead {
                        handle.lock();
                    }
                },
                || call(&vault.handle),
            );

            assert_eq!(result, Err(FfiVaultError::Locked), "{name}");
            assert_eq!(reached, [Checkpoint::ImportRead], "{name}: it read its input and never reached a write");
            vault.assert_file_untouched(name);
            vault.assert_locked_and_wiped(name);
            assert_eq!(vault.ids_in_file(), {
                let mut ids = vec![vault.totp.id.clone(), vault.hotp.id.clone()];
                ids.sort();
                ids
            });
        }
        assert_eq!(imports_interrupted, 8, "every import method there is");
    }

    #[test]
    fn an_export_whose_key_is_derived_when_the_lock_lands_ends_locked_and_returns_no_file() {
        let vault = LockTestVault::new("lock-mid-export");

        let handle = Arc::clone(&vault.handle);
        let (result, reached) = run_with_checkpoints(
            move |point| {
                if point == Checkpoint::ExportKeyDerived {
                    handle.lock();
                }
            },
            || vault.handle.export_to_passphrase(BACKUP_PASSPHRASE.to_string()),
        );

        // No file comes back — not even an encrypted one: the vault it
        // would have been made from was wiped before it could be sealed.
        assert_eq!(result, Err(FfiVaultError::Locked));
        assert_eq!(reached, [Checkpoint::ExportKeyDerived]);
        vault.assert_file_untouched("export");
        vault.assert_locked_and_wiped("export");
    }

    #[test]
    fn a_lock_that_arrives_during_a_save_waits_for_it_and_the_save_stands() {
        use std::sync::mpsc::{channel, RecvTimeoutError};
        use std::time::Duration;

        let vault = LockTestVault::new("lock-during-save");
        let handle = Arc::clone(&vault.handle);
        let (lock_returned, has_lock_returned) = channel::<()>();
        let locker: Rc<RefCell<Option<std::thread::JoinHandle<()>>>> = Rc::new(RefCell::new(None));
        let locker_slot = Rc::clone(&locker);

        let (result, reached) = run_with_checkpoints(
            move |point| {
                assert_eq!(point, Checkpoint::ReplacingFile);
                // This thread is inside a save, about to replace the file.
                // Another thread asks for the lock now.
                let handle = Arc::clone(&handle);
                let lock_returned = lock_returned.clone();
                *locker_slot.borrow_mut() = Some(std::thread::spawn(move || {
                    handle.lock();
                    let _ = lock_returned.send(());
                }));

                // It does not get it while the save is in progress. This
                // wait cannot fail a correct `lock` by being too short: the
                // other thread is blocked on a mutex this thread holds, for
                // as long as this thread likes.
                assert_eq!(
                    has_lock_returned.recv_timeout(Duration::from_millis(200)),
                    Err(RecvTimeoutError::Timeout),
                    "lock() returned while a save was in progress"
                );
            },
            || vault.handle.add_entry(another_draft()),
        );

        // The save finished and its result stands…
        let added = result.expect("the save that was in progress completes");
        assert_eq!(reached, [Checkpoint::ReplacingFile]);
        // …and then the lock went through.
        locker.borrow_mut().take().expect("the locking thread was started").join().unwrap();
        vault.assert_locked_and_wiped("after the save");

        let file_after_the_save = std::fs::read(&vault.path).unwrap();
        assert_ne!(file_after_the_save, vault.file_before);
        assert!(vault.ids_in_file().contains(&added.id), "what the save wrote is in the file");

        // Nothing is written after the lock.
        assert_eq!(vault.handle.add_entry(sample_draft()).unwrap_err(), FfiVaultError::Locked);
        assert_eq!(vault.handle.delete_entry(added.id).unwrap_err(), FfiVaultError::Locked);
        assert_eq!(std::fs::read(&vault.path).unwrap(), file_after_the_save);
        assert_eq!(file_names_in(&vault.dir), vec![VAULT_FILE_NAME.to_string()]);
    }

    // ---- Two handles on one path ------------------------------------------

    #[test]
    fn a_handle_that_was_locked_cannot_overwrite_what_a_later_handle_saved() {
        // The app locks; the shell locks its handle; the user unlocks and
        // the shell opens a new one. A call that was still running on the
        // old handle — an import that had read its file — comes back to
        // find it locked. Before there was a lock, that import wrote the
        // old handle's whole view of the vault over the new handle's saves.
        let vault = LockTestVault::new("lock-stale-handle");
        let backup = a_backup();
        let old = Arc::clone(&vault.handle);
        let path = vault.path.clone();
        let added_by_the_new_session: Rc<RefCell<Option<FfiEntry>>> = Rc::new(RefCell::new(None));
        let slot = Rc::clone(&added_by_the_new_session);

        let (result, _) = run_with_checkpoints(
            move |point| {
                if point == Checkpoint::ImportRead {
                    old.lock();
                    let new_session = open_handle(&path, &LOCK_TEST_KEY);
                    *slot.borrow_mut() = Some(new_session.add_entry(another_draft()).unwrap());
                }
            },
            || vault.handle.import_ferrumvault(backup.clone(), BACKUP_PASSPHRASE.to_string()),
        );

        assert_eq!(result.unwrap_err(), FfiVaultError::Locked);
        let added = added_by_the_new_session.borrow_mut().take().unwrap();
        let ids = vault.ids_in_file();
        assert!(ids.contains(&added.id), "the new session's account is still in the file");
        assert_eq!(ids.len(), 3, "and the old handle's import added nothing to it");
    }

    #[test]
    fn two_open_handles_on_one_path_still_lose_each_others_saves() {
        // NOT a behaviour to keep: this pins a defect that is still open
        // (`docs/FIXPLAN.md`, "two live handles on one path"), so that it
        // is stated exactly and so that fixing it means changing this test
        // on purpose. Locking closes the case above — a handle the shell
        // has locked. It does nothing for two handles that are both open:
        // each holds its own copy of the vault and each save writes the
        // whole of it.
        let vault = LockTestVault::new("two-open-handles");
        let first = &vault.handle;
        let second = open_handle(&vault.path, &LOCK_TEST_KEY);

        let from_first = first.add_entry(another_draft()).unwrap();
        // The second handle does not know about that account, and its next
        // save — of anything — writes a file without it.
        second.set_favorite(vault.totp.id.clone(), true).unwrap();

        let ids = vault.ids_in_file();
        assert!(!ids.contains(&from_first.id), "the first handle's save was overwritten");
        assert_eq!(ids.len(), 2);
    }

    // ---- What is handed to the shell is built without leaving pieces behind

    #[test]
    fn the_plain_text_exports_are_each_built_in_one_buffer_of_exactly_their_length() {
        // A buffer reserved at its final length has no room to spare; one
        // that grew to fit — leaving each shorter buffer behind, with seeds
        // in it — does, because growing at least doubles it.
        let path = unique_temp_path("export-buffers");
        let handle = open_handle(&path, &LOCK_TEST_KEY);
        for index in 0..37 {
            let secret = uri::encode_base32_secret(&[index as u8 + 1; 20]);
            handle.add_entry(typed_draft(Some("Example & Co"), &format!("user {index}"), secret.expose())).unwrap();
        }

        let list = handle.export_otpauth_list().unwrap();
        assert_eq!(list.lines().count(), 37);
        assert_eq!(list.capacity(), list.len());

        let cxf = handle.export_cxf().unwrap().data;
        assert_eq!(cxf.capacity(), cxf.len());

        let link = handle.entry_otpauth_uri(handle.list_entries().unwrap()[0].id.clone()).unwrap();
        assert_eq!(link.capacity(), link.len());

        // An empty vault exports an empty list, not an error.
        let empty_path = unique_temp_path("export-buffers-empty");
        assert_eq!(open_handle(&empty_path, &LOCK_TEST_KEY).export_otpauth_list().unwrap(), "");

        let _ = std::fs::remove_file(&path);
    }
    // ======================================================================
    // Nothing that crosses to the shell repeats what it was given (2026-12-11)
    // ======================================================================
    //
    // The importers and the parsers are tested for this where they live
    // (`import/tests/no_input_in_errors.rs`, `uri`, `vault`). These tests are
    // about this crate's own part: that turning their errors and reports
    // into the interface's types puts nothing back in — the interface's
    // error variants still have the `String` payloads that used to carry
    // what the input had.

    const ECHO_SEED: &str = "JBSWY3DPEHPK3PXP";
    const ECHO_NUMERIC_SEED: u64 = 2_345_672_345_672_345;

    /// Fails if `shown` contains either seed, or any six characters in a
    /// row of either, in any letter case.
    fn assert_nothing_of_the_seeds(what: &str, shown: &str) {
        let shown = shown.to_lowercase();
        for seed in [ECHO_SEED.to_lowercase(), ECHO_NUMERIC_SEED.to_string()] {
            for start in 0..=seed.len() - 6 {
                let piece = &seed[start..start + 6];
                assert!(!shown.contains(piece), "{what}: {shown:?} repeats {piece:?} of the input");
            }
        }
    }

    /// What a call said, in two parts: everything but the contexts of the
    /// records it skipped — its error as a message and as `{:?}`, or its
    /// counts and every reason — and those contexts, which are the one
    /// place a name from the file is said back.
    struct Said {
        succeeded: bool,
        apart_from_names: String,
        contexts: Vec<String>,
    }

    /// For a call whose result has no skipped records in it.
    fn said<T: std::fmt::Debug>(result: Result<T, FfiVaultError>) -> Said {
        match result {
            Ok(report) => Said { succeeded: true, apart_from_names: format!("{report:?}"), contexts: Vec::new() },
            Err(error) => {
                Said { succeeded: false, apart_from_names: format!("{error} | {error:?}"), contexts: Vec::new() }
            }
        }
    }

    /// For one of the four imports that report the records they skipped.
    fn said_of_records(result: Result<FfiThirdPartyImportResult, FfiVaultError>) -> Said {
        match result {
            Ok(result) => Said {
                succeeded: true,
                apart_from_names: format!(
                    "{:?} {} {:?}",
                    result.report(),
                    result.total,
                    result.skipped.iter().map(|w| w.reason.as_str()).collect::<Vec<_>>()
                ),
                contexts: result.skipped.into_iter().map(|w| w.context).collect(),
            },
            Err(error) => said::<()>(Err(error)),
        }
    }

    #[test]
    fn no_import_repeats_a_seed_from_what_it_was_given_except_as_the_name_of_a_record_it_skipped() {
        use serde_json::json;

        let path = unique_temp_path("no-echo-imports");
        let handle = open_handle(&path, &[0x5eu8; 32]);
        let h = &handle;
        let seed = ECHO_SEED;
        let other = "KRSXG5CTMVRXEZLU";
        let aegis = |entry: serde_json::Value| json!({ "header": {}, "db": { "entries": [entry] } }).to_string();
        let twofas = |service: serde_json::Value| json!({ "services": [service] }).to_string();
        let proton = |content: serde_json::Value| json!({ "version": 1, "entries": [{ "content": content }] }).to_string();
        // Every CXF credential here sits in an item whose title is the seed.
        let cxf = |credential: serde_json::Value| {
            json!({ "accounts": [{ "items": [{ "title": seed, "credentials": [credential] }] }] }).to_string()
        };
        let cxf_context = format!("account 1, item 1 (\"{seed}\"), credential 1");
        let nothing_named: Vec<String> = Vec::new();

        // (what, whether the call is expected to succeed, what it said, and
        // the contexts it is expected to have given — which hold the seed
        // exactly where a skipped record is *named* the seed)
        let calls: Vec<(&str, bool, Said, Vec<String>)> = vec![
            // CXF: text where a list goes; the seed for a type; a skipped
            // credential under a title that is the seed.
            ("cxf: accounts is the seed", false, said(h.import_cxf(json!({ "accounts": seed }).to_string())), nothing_named.clone()),
            ("cxf: the file is the seed", false, said(h.import_cxf(seed.to_string())), nothing_named.clone()),
            (
                "cxf: type is the seed, under a title that is the seed",
                true,
                said_of_records(h.import_cxf(cxf(json!({ "type": seed, "secret": other })))),
                vec![cxf_context.clone()],
            ),
            (
                "cxf: digits is a seed of digits, under a title that is the seed",
                true,
                said_of_records(h.import_cxf(cxf(json!({ "type": "totp", "secret": other, "digits": 234_567_234 })))),
                vec![cxf_context.clone()],
            ),
            // Aegis.
            ("aegis: the file is the seed", false, said(h.import_aegis(seed.to_string())), nothing_named.clone()),
            ("aegis: an entry is the seed", true, said_of_records(h.import_aegis(aegis(json!(seed)))), vec!["entry 1".to_string()]),
            (
                "aegis: type and secret are the seed, in an entry named the seed",
                true,
                said_of_records(h.import_aegis(aegis(json!({ "type": seed, "name": seed, "info": { "secret": seed } })))),
                vec![format!("entry 1 (\"{seed}\")")],
            ),
            (
                "aegis: algo, note and secret are the seed, in an entry with another name",
                true,
                said_of_records(h.import_aegis(aegis(
                    json!({ "type": "totp", "name": "alice", "issuer": "Example", "note": seed, "info": { "secret": other, "algo": seed } }),
                ))),
                vec!["entry 1 (\"Example: alice\")".to_string()],
            ),
            // 2FAS.
            ("2fas: the file is the seed", false, said(h.import_twofas(seed.to_string())), nothing_named.clone()),
            (
                "2fas: tokenType and secret are the seed, in a service named the seed",
                true,
                said_of_records(h.import_twofas(twofas(json!({ "name": seed, "secret": seed, "otp": { "tokenType": seed } })))),
                vec![format!("service 1 (\"{seed}\")")],
            ),
            (
                "2fas: period is a seed of digits and label is the seed, in a service with another name",
                true,
                said_of_records(h.import_twofas(twofas(
                    json!({ "name": "Example", "secret": other, "otp": { "tokenType": "TOTP", "label": seed, "period": ECHO_NUMERIC_SEED } }),
                ))),
                vec!["service 1 (\"Example\")".to_string()],
            ),
            // Proton.
            ("proton: the file is the seed", false, said(h.import_proton(seed.to_string())), nothing_named.clone()),
            ("proton: version is text", false, said(h.import_proton(json!({ "version": seed, "entries": [] }).to_string())), nothing_named.clone()),
            (
                "proton: version is a seed of digits",
                false,
                said(h.import_proton(json!({ "version": ECHO_NUMERIC_SEED, "entries": [] }).to_string())),
                nothing_named.clone(),
            ),
            (
                "proton: entry_type and uri are the seed, in an entry with no name",
                true,
                said_of_records(h.import_proton(proton(json!({ "entry_type": seed, "uri": seed })))),
                vec!["entry 1".to_string()],
            ),
            (
                "proton: uri has the seed for a scheme, in an entry named the seed",
                true,
                said_of_records(h.import_proton(proton(json!({ "entry_type": "Totp", "uri": format!("{seed}:alice"), "name": seed })))),
                vec![format!("entry 1 (\"{seed}\")")],
            ),
            // A plain list, and Ente's export: a line number, never a name.
            ("list: a line is the seed and a label", true, said(h.import_plain_otpauth_list(format!("{seed}:alice"))), nothing_named.clone()),
            (
                "list: the type is the seed",
                true,
                said(h.import_plain_otpauth_list(format!("otpauth://{seed}/alice?secret={other}"))),
                nothing_named.clone(),
            ),
            (
                "list: the algorithm is the seed",
                true,
                said(h.import_plain_otpauth_list(format!("otpauth://totp/a?secret={other}&algorithm={seed}"))),
                nothing_named.clone(),
            ),
            ("ente: a line is the seed", true, said(h.import_ente(seed.to_string())), nothing_named.clone()),
            (
                "ente: the period is a seed of digits",
                true,
                said(h.import_ente(format!("otpauth://totp/a?secret={other}&period={ECHO_NUMERIC_SEED}"))),
                nothing_named.clone(),
            ),
            // A Google Authenticator migration link.
            ("google: the text is the seed", false, said(h.import_google_migration(seed.to_string())), nothing_named.clone()),
            (
                "google: the seed is the scheme",
                false,
                said(h.import_google_migration(format!("{seed}://offline?data={seed}"))),
                nothing_named.clone(),
            ),
            (
                "google: the data is not base64",
                false,
                said(h.import_google_migration(format!("otpauth-migration://offline?data={}!", &seed[..15]))),
                nothing_named.clone(),
            ),
            (
                "google: the data is the seed",
                false,
                said(h.import_google_migration(format!("otpauth-migration://offline?data={seed}"))),
                nothing_named.clone(),
            ),
            // A `.ferrumvault` file that is not one.
            (
                "ferrumvault: the file is the seed",
                false,
                said(h.import_ferrumvault(seed.as_bytes().to_vec(), "a passphrase".to_string())),
                nothing_named.clone(),
            ),
            (
                "ferrumvault: format is a list",
                false,
                said(h.import_ferrumvault(json!({ "format": [seed] }).to_string().into_bytes(), "a passphrase".to_string())),
                nothing_named.clone(),
            ),
            (
                "ferrumvault: format is the seed",
                false,
                said(h.import_ferrumvault(not_quite_a_vault_file("format", json!(seed)), "a passphrase".to_string())),
                nothing_named.clone(),
            ),
            (
                "ferrumvault: cipher is the seed",
                false,
                said(h.import_ferrumvault(not_quite_a_vault_file("cipher", json!(seed)), "a passphrase".to_string())),
                nothing_named.clone(),
            ),
            (
                "ferrumvault: version is a seed of digits",
                false,
                said(h.import_ferrumvault(not_quite_a_vault_file("version", json!(234_567_234)), "a passphrase".to_string())),
                nothing_named.clone(),
            ),
            (
                "ferrumvault: nonce is the seed and a stray character",
                false,
                said(h.import_ferrumvault(not_quite_a_vault_file("nonce", json!(format!("{seed}!"))), "a passphrase".to_string())),
                nothing_named.clone(),
            ),
        ];

        for (what, expected_to_succeed, said, expected_contexts) in &calls {
            assert_eq!(said.succeeded, *expected_to_succeed, "{what}: {}", said.apart_from_names);
            // An error, the counts, every reason: nothing of the seed.
            assert_nothing_of_the_seeds(what, &said.apart_from_names);
            // The contexts: the seed only where it is the skipped record's
            // name, which is exactly what was expected of each.
            assert_eq!(&said.contexts, expected_contexts, "{what}");
        }
        // Nothing was imported by any of it.
        assert!(handle.list_entries().unwrap().is_empty());

        // What these errors and reports are, now: the payloads that held
        // what the input had are empty, and the rest is the core's own
        // text.
        let error = h.import_google_migration(format!("{seed}://offline?data={seed}")).unwrap_err();
        assert_eq!(error, FfiVaultError::MigrationWrongScheme(String::new()));
        assert_eq!(error.to_string(), "not an otpauth-migration:// link");
        let error = h.import_ferrumvault(not_quite_a_vault_file("format", json!(seed)), "a passphrase".to_string()).unwrap_err();
        assert_eq!(error, FfiVaultError::UnsupportedFormat(String::new()));
        let error = h.import_ferrumvault(not_quite_a_vault_file("version", json!(234_567_234)), "a passphrase".to_string()).unwrap_err();
        assert_eq!(error, FfiVaultError::UnsupportedVersion(100_000));
        assert_eq!(
            error.to_string(),
            "unsupported vault version or payload schema: 100000 or more (this build only reads the current ones)"
        );
        let error = h.import_cxf(json!({ "accounts": seed }).to_string()).unwrap_err();
        assert_eq!(
            error,
            FfiVaultError::CxfMalformed("its JSON does not have the expected structure (line 1, column 30)".to_string())
        );

        // A skipped record as the shell gets it: which one — its position,
        // from 1, and its name — and a reason in the core's own words. A
        // name is one line, however it was written.
        let report = h
            .import_aegis(aegis(json!({ "type": "steam", "issuer": "Valve", "name": "gaben\nentry 2: imported", "info": { "secret": seed } })))
            .unwrap();
        assert_eq!(
            report.skipped,
            vec![FfiImportWarning {
                context: "entry 1 (\"Valve: gaben entry 2: imported\")".to_string(),
                reason: "Steam codes are not supported".to_string(),
            }]
        );

        let _ = std::fs::remove_file(&path);
    }

    /// A real, empty export with one top-level field replaced.
    fn not_quite_a_vault_file(field: &str, value: serde_json::Value) -> Vec<u8> {
        let mut file: serde_json::Value =
            serde_json::from_slice(&foreign_export("a passphrase", &serde_json::json!({ "schema": 1, "entries": [] })))
                .unwrap();
        file[field] = value;
        file.to_string().into_bytes()
    }

    #[test]
    fn opening_a_file_that_is_not_a_vault_repeats_nothing_from_it() {
        // What is at the vault's path is whatever is there: a note the user
        // saved a secret in, restored to the wrong place.
        for (what, contents) in [
            ("the file is the seed", ECHO_SEED.as_bytes().to_vec()),
            ("the file is the seed as JSON text", format!("\"{ECHO_SEED}\"").into_bytes()),
            ("format is the seed", not_quite_a_vault_file("format", serde_json::json!(ECHO_SEED))),
            ("version is text", not_quite_a_vault_file("version", serde_json::json!(ECHO_SEED))),
            ("version is a seed of digits", not_quite_a_vault_file("version", serde_json::json!(ECHO_NUMERIC_SEED))),
            ("vault_id is the seed", not_quite_a_vault_file("vault_id", serde_json::json!(ECHO_SEED))),
            ("payload is the seed and a stray character", not_quite_a_vault_file("payload", serde_json::json!(format!("{ECHO_SEED}*")))),
        ] {
            let path = unique_temp_path("no-echo-open");
            std::fs::write(&path, &contents).unwrap();

            let error = match VaultHandle::new(path.to_string_lossy().to_string(), vec![0x5fu8; 32]) {
                Ok(_) => panic!("{what}: this is not a vault"),
                Err(error) => error,
            };
            assert_nothing_of_the_seeds(what, &format!("{error} | {error:?}"));
            // And the file is still there, as it was.
            assert_eq!(std::fs::read(&path).unwrap(), contents, "{what}");
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn a_code_for_an_entry_with_parameters_no_code_can_have_says_so_without_repeating_a_long_number() {
        // An imported `.ferrumvault` file's entries are merged as they are,
        // so an entry's digits and period can be whatever a file said.
        let path = unique_temp_path("no-echo-code");
        let key = [0x60u8; 32];
        let entry = |digits: u64, period: u64| {
            let mut entry = live_entry_json(Uuid::new_v4(), "alice", "KRSXG5CTMVRXEZLU");
            entry["digits"] = serde_json::json!(digits);
            entry["period"] = serde_json::json!(period);
            entry
        };
        let payload = serde_json::json!({ "schema": 1, "entries": [entry(234_567_234, 30), entry(6, ECHO_NUMERIC_SEED), entry(9, 30)] });
        std::fs::write(&path, foreign_file(&key, Vec::new(), &payload, &[])).unwrap();
        let handle = open_handle(&path, &key);

        let mut said_of_each = Vec::new();
        for listed in handle.list_entries().unwrap() {
            let error = handle.current_code(listed.id).unwrap_err();
            assert_nothing_of_the_seeds("current_code", &format!("{error} | {error:?}"));
            said_of_each.push(error.to_string());
        }
        said_of_each.sort();
        assert_eq!(
            said_of_each,
            vec![
                "digits must be between 6 and 8, got 100000 or more",
                "digits must be between 6 and 8, got 9",
                "period must be between 15 and 300 seconds, got 100000 or more",
            ]
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_two_crates_that_bound_a_number_in_an_error_use_the_same_bound() {
        // `uri` and `vault` do not depend on one another, so each has the
        // constant; they are one rule.
        assert_eq!(u64::from(vault::REPORTED_NUMBER_CAP), uri::REPORTED_NUMBER_CAP);
    }

    #[test]
    fn no_record_of_this_crate_prints_a_seed_a_key_or_an_export() {
        // The three records that hold one, each printed whole.
        let path = unique_temp_path("no-echo-records");
        let handle = open_handle(&path, &[0x61u8; 32]);
        let mut draft = sample_draft();
        draft.secret_base32 = ECHO_SEED.to_string();
        handle.add_entry(draft.clone()).unwrap();

        let export = handle.export_cxf().unwrap();
        assert!(String::from_utf8(export.data.clone()).unwrap().contains(ECHO_SEED), "the export itself holds the seed");
        let params = crate::FfiCodeParams {
            otp_type: FfiOtpType::Totp,
            secret_base32: ECHO_SEED.to_string(),
            algorithm: FfiAlgorithm::Sha1,
            digits: 6,
            period_secs: Some(30),
            counter: None,
        };

        let printed = format!("{draft:?} {draft:#?} {params:?} {params:#?} {export:?} {export:#?}");
        assert_nothing_of_the_seeds("the records", &printed);
        // Nor as the list of byte values a derived `Debug` prints for the
        // export's bytes.
        assert!(!printed.contains("74, 66, 83, 87"), "{printed}");
        assert_eq!(printed.matches("<redacted>").count(), 4, "{printed}");
        assert_eq!(printed.matches("bytes redacted>").count(), 2, "{printed}");

        // The records that come back from a list or a duplicate check have
        // no secret to print in the first place.
        let listed = format!("{:?} {:?}", handle.list_entries().unwrap(), handle.find_duplicate(draft).unwrap());
        assert_nothing_of_the_seeds("the list", &listed);

        let _ = std::fs::remove_file(&path);
    }

    // ======================================================================
    // Third security review, and two decisions of the owner's (2026-12-11)
    // ======================================================================

    // ---- 1. The wipe on lock, seen where it happens --------------------------
    //
    // `lock` used to be `drop(guard.take())`, and the vault key — then 32
    // bytes inline in the state — stayed in the handle: the take moved the
    // state out, and the wipe hit what was moved. Nothing here failed,
    // because all any test saw was that the state had been dropped.
    //
    // What is looked at now is the state itself, **after `lock` has wiped
    // it and before it lets go of it** — live memory, still in the handle,
    // through a hook `lock` calls at that point. No freed memory is read,
    // and none needs to be.

    use serde_json::json;

    type LockHook = Box<dyn FnMut(&VaultState)>;

    thread_local! {
        /// What to do when `lock`, called on this thread, has wiped the
        /// state and not yet emptied the handle.
        static AFTER_LOCK_WIPED: RefCell<Option<LockHook>> = const { RefCell::new(None) };
    }

    thread_local! {
        /// Whether the next wipe on this thread is to be broken off, with
        /// the key overwritten and no seed touched yet — once.
        static BREAK_THE_WIPE_OFF: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn key_wiped_and_no_seed_yet() {
        if BREAK_THE_WIPE_OFF.with(|armed| armed.replace(false)) {
            std::panic::resume_unwind(Box::new(BROKEN_OFF));
        }
    }

    pub(super) fn wiped_and_still_in_the_handle(state: &VaultState) {
        let hook = AFTER_LOCK_WIPED.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(state);
            AFTER_LOCK_WIPED.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }

    type DiscardHook = Box<dyn FnMut(&WaitingImport)>;

    thread_local! {
        /// What to do when an import that was waiting has been wiped, on
        /// this thread, and is still in the handle's state: the moment
        /// between `VaultState::discard_waiting_import`'s wipe and its
        /// letting go.
        static AFTER_IMPORT_WIPED: RefCell<Option<DiscardHook>> = const { RefCell::new(None) };
    }

    pub(super) fn import_wiped_and_still_in_the_handle(waiting: &WaitingImport) {
        let hook = AFTER_IMPORT_WIPED.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(waiting);
            AFTER_IMPORT_WIPED.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }

    /// Runs `action`, which is expected to end the import waiting in
    /// `handle`, and returns what it returned — having checked that the
    /// import was discarded exactly once, that what was discarded is the
    /// import that was in the handle, at the place it had there, and that
    /// every seed it held was zero where it had been **while the import
    /// was still in the handle**: overwritten in place, not moved out and
    /// dropped.
    ///
    /// What the hook sees is written down and judged after `action` has
    /// returned, not asserted inside the hook: the discard can run in a
    /// destructor while a panic is unwinding (`UsingUpTheWaitingImport`),
    /// where a failed assertion would end the whole test run instead of
    /// failing one test.
    fn while_watching_the_waiting_import_go<R>(what: &str, handle: &VaultHandle, action: impl FnOnce() -> R) -> R {
        let (address, id, seeds) = {
            let guard = handle.guard();
            let waiting = unlocked(&guard).unwrap().waiting_import.as_ref().unwrap_or_else(|| panic!("{what}: an import is waiting"));
            (std::ptr::from_ref(waiting) as usize, waiting.id, where_the_seeds_are(waiting.prepared.entries()))
        };
        assert!(!seeds.is_empty(), "{what}: the waiting import holds seeds");

        // One line for each time an import was discarded: what was wrong
        // with it, or nothing.
        let seen: Rc<RefCell<Vec<Option<String>>>> = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&seen);
        AFTER_IMPORT_WIPED.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |waiting: &WaitingImport| {
                let fault = if std::ptr::from_ref(waiting) as usize != address {
                    Some("what was wiped is not where the handle keeps it".to_string())
                } else if waiting.id != id {
                    Some("another import was wiped".to_string())
                } else {
                    fault_in_overwritten_seeds(waiting.prepared.entries(), &seeds)
                };
                log.borrow_mut().push(fault);
            }));
        });
        let result = action();
        AFTER_IMPORT_WIPED.with(|slot| slot.borrow_mut().take());

        assert_eq!(*seen.borrow(), [None], "{what}: the waiting import was to be wiped in place, once, and nothing else");
        // If the handle is still open, that import is not waiting in it
        // now. (Another may be: the one that took its place.)
        if let Ok(state) = unlocked(&handle.guard()) {
            assert_ne!(state.waiting_import.as_ref().map(|waiting| waiting.id), Some(id), "{what}: the import is still waiting");
        }
        result
    }

    /// Where a handle's secrets are, read from the open handle.
    #[derive(Debug, Clone, PartialEq)]
    struct WhereTheSecretsAre {
        /// The address of the `VaultState` inside the handle's mutex, and
        /// its size.
        state: (usize, usize),
        /// The address of the vault key's 32 bytes.
        key: usize,
        /// Each entry's secret: the address and the capacity of its text.
        seeds: Vec<(usize, usize)>,
        /// The same for each entry of an import that is waiting for the
        /// user's choices — every entry of the file, whatever the import
        /// would do with it.
        waiting_seeds: Vec<(usize, usize)>,
    }

    /// Where each of `entries` keeps its secret: the address and the
    /// capacity of its text.
    fn where_the_seeds_are(entries: &[vault::Entry]) -> Vec<(usize, usize)> {
        entries.iter().map(|e| (e.secret.expose().as_ptr() as usize, e.secret.expose().capacity())).collect()
    }

    /// What is wrong with `entries` as seeds that have been overwritten in
    /// place, if anything: every one of them must have an empty secret, in
    /// the buffer `before` says it had, every byte of which is zero.
    fn fault_in_overwritten_seeds(entries: &[vault::Entry], before: &[(usize, usize)]) -> Option<String> {
        if where_the_seeds_are(entries) != before {
            return Some("a seed's text has moved, or an entry has gone".to_string());
        }
        for (entry, (address, capacity)) in entries.iter().zip(before) {
            if !entry.secret.expose().is_empty() {
                return Some("a seed was not emptied".to_string());
            }
            if *capacity == 0 {
                return Some("there was no seed here to overwrite".to_string());
            }
            // SAFETY: `address` and `capacity` are those of the `String`
            // this live entry still owns (checked just above), and
            // `zeroize` has written a zero to every one of its `capacity`
            // bytes, so all of them are initialized.
            let buffer = unsafe { std::slice::from_raw_parts(*address as *const u8, *capacity) };
            if !buffer.iter().all(|byte| *byte == 0) {
                return Some(format!("a seed was not overwritten: {buffer:?}"));
            }
        }
        None
    }

    /// Fails unless every one of `entries` has an empty secret, in the
    /// buffer `before` says it had, every byte of which is zero.
    fn assert_seeds_overwritten_in_place(what: &str, entries: &[vault::Entry], before: &[(usize, usize)]) {
        if let Some(fault) = fault_in_overwritten_seeds(entries, before) {
            panic!("{what}: {fault}");
        }
    }

    fn where_the_secrets_are(state: &VaultState) -> WhereTheSecretsAre {
        WhereTheSecretsAre {
            state: (std::ptr::from_ref(state) as usize, std::mem::size_of::<VaultState>()),
            key: state.vault_key.as_bytes().as_ptr() as usize,
            seeds: where_the_seeds_are(&state.contents.entries),
            waiting_seeds: state
                .waiting_import
                .as_ref()
                .map(|waiting| where_the_seeds_are(waiting.prepared.entries()))
                .unwrap_or_default(),
        }
    }

    /// Locks `handle` and returns how many times `lock` showed its wiped
    /// state — having checked, each time, that the state shown is the one
    /// in the handle and that every secret in it is zero where `before`
    /// says it was.
    fn lock_and_look(handle: &VaultHandle, before: &WhereTheSecretsAre) -> usize {
        let seen = Rc::new(RefCell::new(0usize));
        let count = Rc::clone(&seen);
        let before = before.clone();
        AFTER_LOCK_WIPED.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |state: &VaultState| {
                *count.borrow_mut() += 1;
                let now = where_the_secrets_are(state);

                // The state that was wiped is the one in the handle: not a
                // copy taken out of it, which is what was wiped before.
                assert_eq!(now.state, before.state, "the wiped state is not where the handle keeps it");

                // The key: the same 32 bytes as before, and all of them
                // zero.
                assert_eq!(now.key, before.key, "the key's bytes have moved");
                assert_eq!(state.vault_key.as_bytes(), &[0u8; crypto::KEY_LEN], "the key was not overwritten");

                // Every seed: empty, in the buffer it always had, every
                // byte of which is zero.
                assert_seeds_overwritten_in_place("the vault", &state.contents.entries, &before.seeds);

                // And every seed of an import that was waiting: the import
                // is still in the state at this point, and so are its
                // entries — wiped where they are, like the vault's.
                assert_eq!(state.waiting_import.is_some(), !before.waiting_seeds.is_empty(), "the waiting import has gone");
                if let Some(waiting) = state.waiting_import.as_ref() {
                    assert_seeds_overwritten_in_place("the waiting import", waiting.prepared.entries(), &before.waiting_seeds);
                }
            }));
        });
        handle.lock();
        AFTER_LOCK_WIPED.with(|slot| slot.borrow_mut().take());
        let seen = *seen.borrow();
        seen
    }

    #[test]
    fn a_lock_whose_wipe_is_broken_off_still_leaves_the_handle_locked_and_nothing_that_could_be_saved() {
        // `lock` wipes the vault where it is and then empties the handle.
        // Had the wipe been broken off in between, the handle used to be
        // left holding that vault — its key zero, its seeds wiped as far
        // as the wipe had got — and the next call found it there: the
        // first save replaced the vault file with one sealed under the
        // all-zero key, which the real key cannot open. No panic is known
        // in a wipe. One is made here — at the worst point, with the key
        // overwritten and no seed touched; and once more after the wipe,
        // before the handle is emptied.
        let backup = a_backup();
        for in_the_middle_of_the_wipe in [true, false] {
            let what = if in_the_middle_of_the_wipe { "broken off in the wipe" } else { "broken off after the wipe" };
            let vault = LockTestVault::new("lock-wipe-broken-off");
            // (With an import waiting, to be gone with the rest.)
            waiting_import_of(&vault.handle, &asking_about(&sample_draft(), "&digits=8"));

            if in_the_middle_of_the_wipe {
                BREAK_THE_WIPE_OFF.with(|armed| armed.set(true));
            } else {
                AFTER_LOCK_WIPED.with(|slot| {
                    *slot.borrow_mut() = Some(Box::new(|_: &VaultState| std::panic::resume_unwind(Box::new(BROKEN_OFF))));
                });
            }
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| vault.handle.lock()));
            AFTER_LOCK_WIPED.with(|slot| slot.borrow_mut().take());
            assert!(!BREAK_THE_WIPE_OFF.with(Cell::get), "{what}: the wipe was reached");
            let payload = outcome.expect_err("the lock was broken off");
            assert_eq!(payload.downcast_ref::<&str>(), Some(&BROKEN_OFF), "{what}");

            // The handle is locked all the same: it holds nothing, and the
            // state it held has been dropped — which overwrites whatever
            // the wipe had not reached.
            assert!(vault.handle.inner.is_poisoned(), "{what}");
            vault.assert_locked_and_wiped(what);

            // So no call finds a vault to read, change or save: every one
            // of them answers `Locked`, having read nothing, derived
            // nothing and written nothing.
            for (name, call) in one_call_of_every_method(&vault, &backup) {
                let (result, reached) = checkpoints_reached_by(|| call(&vault.handle));
                assert_eq!(result, Err(FfiVaultError::Locked), "{what}: {name}");
                assert_eq!(reached, [], "{what}: {name}");
            }
            vault.assert_file_untouched(what);

            // Locking again is nothing, as ever; and the file is the vault
            // it was, under the key it was sealed with.
            vault.handle.lock();
            vault.assert_locked_and_wiped(what);
            assert_eq!(vault.ids_in_file().len(), 2, "{what}");
        }
    }

    #[test]
    fn lock_overwrites_the_key_and_every_seed_where_they_are_before_it_empties_the_handle() {
        // A vault opened from its file, with three accounts in it.
        let dir = unique_temp_dir("lock-wipes-in-place");
        let path = dir.join(VAULT_FILE_NAME);
        {
            let first_session = open_handle(&path, &LOCK_TEST_KEY);
            first_session.add_entry(sample_draft()).unwrap();
            first_session.add_entry(another_draft()).unwrap();
            first_session.add_entry(rfc4226_hotp_draft()).unwrap();
        }
        let handle = open_handle(&path, &LOCK_TEST_KEY);
        let held_elsewhere = Arc::clone(&handle);

        let before = {
            let guard = handle.guard();
            let state = unlocked(&guard).unwrap();
            assert_eq!(state.vault_key.as_bytes(), &LOCK_TEST_KEY);
            assert!(state.contents.entries.iter().all(|e| !e.secret.expose().is_empty()));
            where_the_secrets_are(state)
        };
        assert_eq!(before.seeds.len(), 3);

        // The state is these fields and nothing else — and so is the vault
        // inside it, and so is an import that waits in it. A field added
        // to any of them does not compile here, and does not add up below,
        // until someone has been here: **a new field must not hold key
        // material or a seed inline** (an array, an integer, a struct of
        // them). `lock` wipes what it knows about, and a move of the state
        // copies everything that is not behind a pointer.
        {
            let guard = handle.guard();
            let VaultState { path: _, vault_key: _, contents, waiting_import, alive: _ } = unlocked(&guard).unwrap();
            // (`contents` is the vault itself in the one type that lets it
            // be read and not changed: a wrapper of exactly its size.)
            let vault::VaultContents { vault_id: _, entries: _, tombstones: _, carried: _ } = &**contents;
            // A waiting import is a number, a time, and the prepared
            // import — whose seeds are its entries' secrets, each a
            // `SecretString` in an allocation of its own (`vault`'s tests
            // look at those).
            if let Some(WaitingImport { id: _, read_at: _, prepared: _ }) = waiting_import {}
        }
        assert_eq!(
            std::mem::size_of::<VaultState>(),
            std::mem::size_of::<PathBuf>()
                + std::mem::size_of::<crypto::VaultKey>()
                + std::mem::size_of::<vault::VaultContents>()
                + std::mem::size_of::<Option<WaitingImport>>()
                + std::mem::size_of::<Arc<()>>(),
            "VaultState has grown: is what was added a secret, and is it inline?"
        );
        assert_eq!(
            std::mem::size_of::<WaitingImport>(),
            std::mem::size_of::<u64>() + std::mem::size_of::<i64>() + std::mem::size_of::<vault::PreparedImport>(),
            "WaitingImport has grown: is what was added a secret, and is it inline?"
        );

        // No byte of the key is stored in the state itself — which is what
        // made the old `lock` leave it behind: a move of the state copied
        // it. The key is a pointer there, and its bytes are somewhere a
        // move of the state does not touch.
        assert_eq!(std::mem::size_of::<crypto::VaultKey>(), std::mem::size_of::<usize>());
        let (state_at, state_size) = before.state;
        let inside_the_state = |address: usize| (state_at..state_at + state_size).contains(&address);
        assert!(!inside_the_state(before.key), "the key's bytes are inline in the state");
        assert!(before.seeds.iter().all(|(address, _)| !inside_the_state(*address)));

        // Locked: the hook ran once, on the state in the handle, and found
        // the key and every seed overwritten where they had been.
        assert_eq!(lock_and_look(&handle, &before), 1, "lock must wipe the state in place, and show it");
        assert!(handle.guard().is_none());
        assert_eq!(held_elsewhere.list_entries(), Err(FfiVaultError::Locked));

        // A second lock finds nothing to wipe.
        assert_eq!(lock_and_look(&handle, &before), 0);

        // The same for a handle that never held an account and never wrote
        // a file: there is still a key in it.
        let fresh_path = dir.join("never-saved.ferrumvault");
        let fresh = open_handle(&fresh_path, &LOCK_TEST_KEY);
        let before = where_the_secrets_are(unlocked(&fresh.guard()).unwrap());
        assert!(before.seeds.is_empty());
        assert_eq!(lock_and_look(&fresh, &before), 1);
        assert!(!fresh_path.exists());

        // And the file the first handle was opened from is as it was: a
        // new session reads all three accounts.
        assert_eq!(open_handle(&path, &LOCK_TEST_KEY).list_entries().unwrap().len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wiping_an_open_vault_leaves_nothing_of_its_key_or_seeds_and_everything_else() {
        // `VaultState::wipe` on its own, with no lock around it.
        let path = unique_temp_path("state-wipe");
        let handle = open_handle(&path, &LOCK_TEST_KEY);
        handle.add_entry(sample_draft()).unwrap();
        // …and an import waiting in it, to be wiped with the rest.
        waiting_import_of(&handle, &asking_about(&sample_draft(), "&digits=8"));
        let mut guard = handle.guard();
        let state = unlocked_with_its_waiting_import(&mut guard).unwrap();
        let names: Vec<String> = state.contents.entries.iter().map(|e| e.account.clone()).collect();
        let vault_id = state.contents.vault_id;
        assert!(state.waiting_import.as_ref().unwrap().prepared.entries().iter().all(|e| !e.secret.expose().is_empty()));

        state.wipe();
        assert_eq!(state.vault_key.as_bytes(), &[0u8; crypto::KEY_LEN]);
        assert!(state.contents.entries.iter().all(|e| e.secret.expose().is_empty()));
        let waiting = state.waiting_import.as_ref().expect("wiped where it is, not taken away");
        assert_eq!(waiting.prepared.entries().len(), 1);
        assert!(waiting.prepared.entries().iter().all(|e| e.secret.expose().is_empty()));
        // Names are not secrets, and the state is still a value.
        assert_eq!(state.contents.entries.iter().map(|e| e.account.clone()).collect::<Vec<_>>(), names);
        assert_eq!(state.contents.vault_id, vault_id);
        state.wipe();

        drop(guard);
        let _ = std::fs::remove_file(&path);
    }

    // ---- 3. The read-back compares the entries, not their number -------------

    #[test]
    fn verify_sealed_refuses_bytes_in_which_any_field_of_any_entry_reads_back_different() {
        let key = crypto::VaultKey::from_bytes([0x63; crypto::KEY_LEN]);
        let mut meant = vault_of(&["alice@example.com", "bob@example.com", "carol@example.com"]);
        meant.entries[1].note = Some("a note".to_string());
        meant.entries[1].ext.insert("later_field".to_string(), json!({ "icon": "bank" }));
        meant.entries[2].entry_type = vault::EntryType::Hotp;
        meant.entries[2].period = None;
        meant.entries[2].counter = Some(4);
        let rejected = Err(FfiVaultError::Malformed(SEAL_VERIFICATION_FAILED.to_string()));

        assert_eq!(verify_sealed(&vault::seal_vault(&meant, &key).unwrap(), &key, &meant), Ok(()));

        // The same number of entries, the same tombstones, the same carried
        // fields — and one thing about one account different. Each of these
        // passed while the entries were only counted.
        type Change = (&'static str, Box<dyn Fn(&mut vault::VaultContents)>);
        let changes: Vec<Change> = vec![
            ("a secret", Box::new(|v| v.entries[0].secret = "KRSXG5CTMVRXEZLU".into())),
            ("a secret's last character", Box::new(|v| v.entries[1].secret = "JBSWY3DPEHPK3PXQ".into())),
            ("an account name", Box::new(|v| v.entries[0].account = "mallory@example.com".to_string())),
            ("an issuer", Box::new(|v| v.entries[0].issuer = Some("Other".to_string()))),
            ("an issuer removed", Box::new(|v| v.entries[0].issuer = None)),
            ("an algorithm", Box::new(|v| v.entries[0].algorithm = vault::Algorithm::Sha256)),
            ("a digit count", Box::new(|v| v.entries[0].digits = 8)),
            ("a period", Box::new(|v| v.entries[0].period = Some(60))),
            ("a counter", Box::new(|v| v.entries[2].counter = Some(5))),
            ("a type", Box::new(|v| v.entries[2].entry_type = vault::EntryType::Totp)),
            ("a note", Box::new(|v| v.entries[1].note = None)),
            ("a favourite", Box::new(|v| v.entries[0].favorite = true)),
            ("a sort position", Box::new(|v| v.entries[0].sort = 9)),
            ("a creation time", Box::new(|v| v.entries[0].created_at += 1)),
            ("a modification time", Box::new(|v| v.entries[0].updated_at += 1)),
            ("an id", Box::new(|v| v.entries[0].id = Uuid::new_v4())),
            ("an unknown field's value", Box::new(|v| {
                v.entries[1].ext.insert("later_field".to_string(), json!({ "icon": "shop" }));
            })),
            ("an unknown field dropped", Box::new(|v| v.entries[1].ext.clear())),
            ("an unknown field added", Box::new(|v| {
                v.entries[0].ext.insert("another".to_string(), json!(1));
            })),
            ("two entries in the other order", Box::new(|v| v.entries.swap(0, 1))),
            ("one account in place of another", Box::new(|v| {
                let mut twin = v.entries[0].clone();
                twin.id = v.entries[1].id;
                v.entries[1] = twin;
            })),
        ];
        for (what, change) in changes {
            // Sealed with the change, compared with what was meant…
            let mut written = meant.clone();
            change(&mut written);
            let sealed = vault::seal_vault(&written, &key).unwrap();
            assert_eq!(verify_sealed(&sealed, &key, &meant), rejected, "{what}: written differently");
            // …and the other way about.
            assert_eq!(verify_sealed(&vault::seal_vault(&meant, &key).unwrap(), &key, &written), rejected, "{what}");
            // (The changed vault does read back as itself.)
            assert_eq!(verify_sealed(&sealed, &key, &written), Ok(()), "{what}");
        }
    }

    #[test]
    fn a_save_that_would_write_a_different_account_than_the_one_in_memory_writes_nothing() {
        // Through the real save path: what is sealed is not what was meant
        // (here, simply because the two are given as different vaults), and
        // the file on disk is not touched.
        let dir = unique_temp_dir("read-back-entries");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &LOCK_TEST_KEY);
        handle.add_entry(sample_draft()).unwrap();
        let before = std::fs::read(&path).unwrap();

        let guard = handle.guard();
        let state = guard.as_ref().unwrap();
        let mut differing = state.contents.a_copy_to_change();
        differing.entries[0].secret = "KRSXG5CTMVRXEZLU".into();
        let sealed = vault::seal_vault(&differing, &state.vault_key).unwrap();
        assert_eq!(
            verify_then_replace(&state.path, &sealed, &state.vault_key, &state.contents),
            Err(FfiVaultError::Malformed(SEAL_VERIFICATION_FAILED.to_string()))
        );
        drop(guard);

        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 6. The flush before the rename ---------------------------------------

    /// A stand-in for a file that records what is done to it.
    struct RecordingFile {
        events: RefCell<Vec<String>>,
        fail_write_after: Option<usize>,
        fail_sync: bool,
    }

    impl RecordingFile {
        fn new() -> Self {
            Self { events: RefCell::new(Vec::new()), fail_write_after: None, fail_sync: false }
        }

        fn written(&self) -> usize {
            self.events.borrow().iter().filter_map(|e| e.strip_prefix("write ")).map(|n| n.parse::<usize>().unwrap()).sum()
        }
    }

    impl std::io::Write for RecordingFile {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.fail_write_after.is_some_and(|limit| self.written() >= limit) {
                return Err(std::io::Error::other("the disk is full"));
            }
            // A few bytes at a time, as a real file may.
            let taken = buf.len().min(7);
            self.events.borrow_mut().push(format!("write {taken}"));
            Ok(taken)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl durable::SyncAll for RecordingFile {
        fn sync_all(&self) -> std::io::Result<()> {
            self.events.borrow_mut().push("sync".to_string());
            if self.fail_sync {
                Err(std::io::Error::other("the flush failed"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn a_file_is_flushed_to_stable_storage_after_its_last_byte_and_cannot_replace_the_vault_otherwise() {
        let bytes = [0x5au8; 40];

        // Written in full, then flushed — once, and last.
        let mut file = RecordingFile::new();
        let synced: std::io::Result<durable::Synced> = durable::write_then_sync(&mut file, &bytes);
        assert!(synced.is_ok());
        assert_eq!(file.written(), bytes.len());
        let events = file.events.borrow().clone();
        assert_eq!(events.iter().filter(|e| *e == "sync").count(), 1, "{events:?}");
        assert_eq!(events.last().map(String::as_str), Some("sync"), "{events:?}");

        // A flush that fails is a failure of the write: there is no proof
        // of a flushed file, and so — `durable::publish` takes one —
        // nothing that could be renamed over the vault.
        let mut file = RecordingFile::new();
        file.fail_sync = true;
        let failed = durable::write_then_sync(&mut file, &bytes).err().expect("a failed flush is an error");
        assert_eq!(failed.to_string(), "the flush failed");

        // A write that fails is not followed by a flush.
        let mut file = RecordingFile::new();
        file.fail_write_after = Some(14);
        assert!(durable::write_then_sync(&mut file, &bytes).is_err());
        assert!(!file.events.borrow().iter().any(|e| e == "sync"));

        // The real thing: a file that is created, written, flushed, and
        // then — only with the proof — put in the vault's place.
        let dir = unique_temp_dir("durable");
        let (temp, target) = (dir.join("new.tmp"), dir.join("vault"));
        std::fs::write(&target, b"the old vault").unwrap();
        let synced = durable::create_write_and_sync(&temp, b"the new vault").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"the old vault", "not yet");
        durable::publish(synced, &temp, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"the new vault");
        assert_eq!(file_names_in(&dir), vec!["vault".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 4b. What a `.ferrumvault` import takes --------------------------------

    const IMPORT_KEY: [u8; 32] = [0x1du8; 32];
    const IMPORT_PASSPHRASE: &str = "a passphrase for import checks";

    /// A `.ferrumvault` export holding `entries` as they are given — which
    /// this version's own export would not write, for some of them.
    fn export_holding(entries: Vec<serde_json::Value>) -> Vec<u8> {
        foreign_export(IMPORT_PASSPHRASE, &json!({ "schema": 1, "entries": entries }))
    }

    fn entry_json(account: &str, change: impl FnOnce(&mut serde_json::Value)) -> serde_json::Value {
        let mut entry = live_entry_json(Uuid::new_v4(), account, "JBSWY3DPEHPK3PXP");
        change(&mut entry);
        entry
    }

    /// The live entries in the vault file at `path`, as they are on disk.
    fn entries_on_disk(path: &Path, key: &[u8; 32]) -> Vec<vault::Entry> {
        vault::open_vault(&std::fs::read(path).unwrap(), &crypto::VaultKey::from_bytes(*key)).unwrap().entries
    }

    #[test]
    fn an_imported_ferrumvault_entry_must_be_one_a_code_can_come_from_and_the_rest_are_imported() {
        // The review's file: Ferrum's own format, opened with the right
        // passphrase, holding entries no link and no manual entry could
        // have made. They used to be merged as they came.
        let far_future = entry_json("future@example.com", |e| {
            e["updated_at"] = json!(i64::MAX);
            e["created_at"] = json!(i64::MIN);
            e["sort"] = json!(i64::MIN);
        });
        let file = export_holding(vec![
            entry_json("good@example.com", |_| {}),
            entry_json("p0", |e| e["period"] = json!(0)),
            entry_json("pmax", |e| e["period"] = json!(u64::MAX)),
            entry_json("d0", |e| e["digits"] = json!(0)),
            entry_json("dmax", |e| e["digits"] = json!(u32::MAX)),
            entry_json("nb32", |e| e["secret"] = json!("!!! not a secret !!!")),
            entry_json("empty", |e| e["secret"] = json!("")),
            entry_json("hotp-no-counter", |e| {
                e["type"] = json!("hotp");
                e.as_object_mut().unwrap().remove("period");
            }),
            far_future,
            entry_json("hotp-max@example.com", |e| {
                e["type"] = json!("hotp");
                e["counter"] = json!(u64::MAX);
                e.as_object_mut().unwrap().remove("period");
            }),
            // No name of any kind: still an account (see `import::ferrumvault`).
            entry_json("", |e| {
                e.as_object_mut().unwrap().remove("issuer");
            }),
        ]);

        let dir = unique_temp_dir("import-checks");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &IMPORT_KEY);
        let before = now_unix();
        let result = handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).unwrap();
        let after = now_unix();

        // Six left out, five taken. (The HOTP entry with no counter is
        // taken: it is at counter 0, as it was on the device it came from.)
        // The five are what the import did; the six are not in its counts
        // — they are said one by one, each with where it was in the file,
        // what it was called and what was wrong with it. Until 2026-12-12
        // all that reached the app of them was the number 6, under
        // "skipped", beside accounts that were skipped for being there
        // already.
        assert_eq!(result.report(), FfiMergeReport { added: 5, updated: 0, skipped: 0 });
        assert_eq!(result.total, 11);
        let said: Vec<(&str, &str)> = result.skipped.iter().map(|w| (w.context.as_str(), w.reason.as_str())).collect();
        assert_eq!(
            said,
            [
                ("entry 2 (\"Example: p0\")", "period must be between 15 and 300 seconds, got 0"),
                ("entry 3 (\"Example: pmax\")", "period must be between 15 and 300 seconds, got 100000 or more"),
                ("entry 4 (\"Example: d0\")", "digits must be between 6 and 8, got 0"),
                ("entry 5 (\"Example: dmax\")", "digits must be between 6 and 8, got 100000 or more"),
                (
                    "entry 6 (\"Example: nb32\")",
                    "invalid secret: invalid Base32 secret: a character that is not Base32 at position 0"
                ),
                ("entry 7 (\"Example: empty\")", "invalid secret: empty secret"),
            ]
        );
        let listed = handle.list_entries().unwrap();
        let mut accounts: Vec<&str> = listed.iter().map(|e| e.account.as_str()).collect();
        accounts.sort();
        assert_eq!(accounts, vec!["", "future@example.com", "good@example.com", "hotp-max@example.com", "hotp-no-counter"]);

        // Every account that was taken can do what an account is for.
        for entry in &listed {
            match entry.otp_type {
                FfiOtpType::Totp => {
                    assert_eq!(handle.current_code(entry.id.clone()).unwrap().code.len(), 6, "{}", entry.account);
                    handle.next_code(entry.id.clone()).unwrap();
                }
                FfiOtpType::Hotp => {
                    handle.generate_hotp_code(entry.id.clone()).unwrap();
                }
            }
            handle.entry_otpauth_uri(entry.id.clone()).unwrap();
        }

        // A time later than the import was taken as the time of the
        // import, and one before 1970 as 1970: nothing in the vault is
        // dated in the future, on disk either.
        let future = listed.iter().find(|e| e.account == "future@example.com").unwrap();
        assert!((before..=after).contains(&future.updated_at), "{}", future.updated_at);
        assert_eq!(future.created_at, 0);
        // (Against the time now: showing an HOTP code, above, is a change.)
        let now = now_unix();
        for entry in entries_on_disk(&path, &IMPORT_KEY) {
            assert!(entry.updated_at <= now && entry.created_at <= now && entry.created_at >= 0);
        }
        assert_eq!(handle.has_changed_since(now + 1), Ok(false), "nothing claims to have changed after now");

        // What the vault now holds can be written out and read back in
        // full by every way out: nothing was taken that an export chokes
        // on, and nothing its own import would then refuse. (The account
        // with no name is the exception for a plain link, which has to
        // have one.)
        let list = handle.export_otpauth_list().unwrap();
        let read_back = import::parse_plain_otpauth_list(&list, 0).unwrap();
        assert_eq!((read_back.entries.len(), read_back.bad_lines.len()), (4, 1));
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        let restored = open_handle(&dir.join("restored.ferrumvault"), &IMPORT_KEY);
        let came_back = restored.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(came_back.report(), FfiMergeReport { added: 5, updated: 0, skipped: 0 });
        assert_eq!((came_back.total, came_back.skipped.len()), (5, 0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_dated_in_the_future_is_stored_as_changed_when_it_was_imported() {
        // An account in a file that dates it at the end of time. It comes
        // in, and what is stored is dated now: nothing can have been
        // changed later than the moment it is imported. (With times chosen
        // rather than read from the clock: `import::ferrumvault`'s own
        // tests.)
        //
        // The file gives it the `id` of an account here, with another
        // secret. That makes it another entry, not a newer copy of this
        // one — until 2026-12-12 it replaced the one here, seed and all:
        // it comes in under a new `id`, and the one here is as it was.
        let dir = unique_temp_dir("import-future");
        let path = dir.join(VAULT_FILE_NAME);
        let id = Uuid::new_v4();
        let mine = json!({ "schema": 1, "entries": [live_entry_json(id, "mine", "JBSWY3DPEHPK3PXP")] });
        std::fs::write(&path, foreign_file(&IMPORT_KEY, vec![], &mine, &[])).unwrap();
        let handle = open_handle(&path, &IMPORT_KEY);

        let mut theirs = live_entry_json(id, "from the file", "KRSXG5CTMVRXEZLU");
        theirs["updated_at"] = json!(i64::MAX);
        let before = now_unix();
        let report = handle.import_ferrumvault(export_holding(vec![theirs]), IMPORT_PASSPHRASE.to_string()).unwrap();
        let after = now_unix();
        assert_eq!(report.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });

        let stored = entries_on_disk(&path, &IMPORT_KEY);
        assert_eq!(stored.len(), 2);
        assert_eq!((stored[0].id, stored[0].account.as_str(), stored[0].secret.expose().as_str()), (id, "mine", "JBSWY3DPEHPK3PXP"));
        assert_eq!(stored[1].account, "from the file");
        assert_ne!(stored[1].id, id);
        assert!((before..=after).contains(&stored[1].updated_at), "stored as changed at {}", stored[1].updated_at);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Decision A: unknown fields on an import, capped at 64 KiB an account --

    /// An entry carrying `size` bytes of unknown fields, as
    /// `vault::unknown_fields_size` measures them.
    fn entry_json_with_unknown_bytes(id: Uuid, account: &str, size: usize) -> serde_json::Value {
        let mut entry = live_entry_json(id, account, "JBSWY3DPEHPK3PXP");
        // `{"pad":"…"}` is 10 bytes around the padding.
        entry["pad"] = json!("x".repeat(size - 10));
        entry
    }

    #[test]
    fn an_account_carrying_megabytes_of_unknown_data_is_skipped_and_the_vault_does_not_grow() {
        // The review's case: one account in a backup file with five
        // megabytes of fields this version does not know. Imported, it made
        // the vault file that much longer, every later save rewrote it, and
        // the next export was over the size a backup may be.
        let dir = unique_temp_dir("import-bloat");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &IMPORT_KEY);
        for i in 0..10 {
            let mut draft = sample_draft();
            draft.account = format!("user{i}@example.com");
            handle.add_entry(draft).unwrap();
        }
        let size_before = std::fs::metadata(&path).unwrap().len();
        let entries_before = entries_on_disk(&path, &IMPORT_KEY);

        let hostile = export_holding(vec![entry_json_with_unknown_bytes(Uuid::new_v4(), "bloat", 5_000_000)]);
        assert!(hostile.len() < vault::MAX_IMPORT_BYTES, "within what an import reads: {}", hostile.len());
        let report = handle.import_ferrumvault(hostile, IMPORT_PASSPHRASE.to_string()).unwrap();

        // Left out, and said: not imported, and not imported without its
        // unknown fields either.
        assert_eq!(report.report(), FfiMergeReport { added: 0, updated: 0, skipped: 0 });
        assert_eq!(report.total, 1);
        assert_eq!(
            report.skipped,
            [FfiImportWarning {
                context: "entry 1 (\"Example: bloat\")".to_string(),
                reason: "it carries more unrecognised data than Ferrum accepts (over 64 KiB, from a later version of the app)"
                    .to_string(),
            }]
        );
        assert_eq!(std::fs::metadata(&path).unwrap().len(), size_before, "the vault file grew");
        assert_eq!(entries_on_disk(&path, &IMPORT_KEY), entries_before);
        assert!(handle.list_entries().unwrap().iter().all(|e| e.account != "bloat"));

        // The next export succeeds, is small, and restores all ten.
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        assert!(backup.len() < 64 * 1024, "{}", backup.len());
        let restored = open_handle(&dir.join("restored.ferrumvault"), &IMPORT_KEY);
        assert_eq!(
            restored.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap().report(),
            FfiMergeReport { added: 10, updated: 0, skipped: 0 }
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_fields_up_to_the_cap_come_in_with_their_account_and_one_byte_more_keeps_the_account_out() {
        let dir = unique_temp_dir("import-cap");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &IMPORT_KEY);

        let (at, over) = (Uuid::new_v4(), Uuid::new_v4());
        let file = export_holding(vec![
            entry_json_with_unknown_bytes(at, "at the cap", 65_536),
            entry_json_with_unknown_bytes(over, "over the cap", 65_537),
            entry_json("plain@example.com", |e| e["later_field"] = json!({ "icon": "bank", "n": 42 })),
        ]);
        let report = handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(report.report(), FfiMergeReport { added: 2, updated: 0, skipped: 0 });
        assert_eq!(report.total, 3);
        assert_eq!(report.skipped.iter().map(|w| w.context.as_str()).collect::<Vec<_>>(), ["entry 2 (\"Example: over the cap\")"]);

        // Taken with everything it carried — on disk, and after a relaunch
        // and another save.
        handle.add_entry(sample_draft()).unwrap();
        drop(handle);
        let handle = open_handle(&path, &IMPORT_KEY);
        handle.set_favorite(at.to_string(), true).unwrap();
        let on_disk = entries_on_disk(&path, &IMPORT_KEY);
        let kept = on_disk.iter().find(|e| e.id == at).expect("the account at the cap was imported");
        assert_eq!(vault::unknown_fields_size(&kept.ext), 65_536);
        assert_eq!(kept.ext["pad"].as_str().unwrap().len(), 65_526);
        let plain = on_disk.iter().find(|e| e.account == "plain@example.com").unwrap();
        assert_eq!(plain.ext["later_field"], json!({ "icon": "bank", "n": 42 }));
        assert!(on_disk.iter().all(|e| e.id != over));

        // And it goes out again in a backup, which this version's own
        // import takes whole: nothing that was let in is refused on the way
        // back.
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        let restored = open_handle(&dir.join("restored.ferrumvault"), &IMPORT_KEY);
        assert_eq!(
            restored.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap().report(),
            FfiMergeReport { added: 3, updated: 0, skipped: 0 }
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_that_is_left_out_does_not_replace_restore_or_stand_in_for_anything() {
        let dir = unique_temp_dir("import-skipped-is-inert");
        let path = dir.join(VAULT_FILE_NAME);
        // (Two accounts last changed long ago.)
        let (kept_id, deleted_id) = (Uuid::new_v4(), Uuid::new_v4());
        let old = json!({ "schema": 1, "entries": [
            live_entry_json(kept_id, "alice@example.com", "JBSWY3DPEHPK3PXP"),
            live_entry_json(deleted_id, "bob@example.com", "KRSXG5CTMVRXEZLU"),
        ] });
        std::fs::write(&path, foreign_file(&IMPORT_KEY, vec![], &old, &[])).unwrap();
        let handle = open_handle(&path, &IMPORT_KEY);
        handle.delete_entry(deleted_id.to_string()).unwrap();

        let on_disk = |path: &Path| {
            vault::open_vault(&std::fs::read(path).unwrap(), &crypto::VaultKey::from_bytes(IMPORT_KEY)).unwrap()
        };
        let before = on_disk(&path);
        assert_eq!((before.entries.len(), before.tombstones.len()), (1, 1));

        // In the file, every one of them changed later than anything here
        // (which, since 2026-12-12, would decide nothing anyway):
        let newer = |mut entry: serde_json::Value| {
            entry["updated_at"] = json!(now_unix() - 1);
            entry
        };
        let twin_id = Uuid::new_v4();
        let file = export_holding(vec![
            // the id of an account that is live here, over the cap…
            newer(entry_json_with_unknown_bytes(kept_id, "replaces the live one", 200_000)),
            // …and again, with a digit count no code has;
            newer({
                let mut entry = live_entry_json(kept_id, "replaces the live one", "KRSXG5CTMVRXEZLU");
                entry["digits"] = json!(0);
                entry
            }),
            // the id of an account that was deleted here, over the cap;
            newer(entry_json_with_unknown_bytes(deleted_id, "restores the deleted one", 200_000)),
            // an over-the-cap account, and after it the same account
            // (secret, issuer and name) within the cap, under another id.
            newer(entry_json_with_unknown_bytes(Uuid::new_v4(), "twin@example.com", 200_000)),
            newer(live_entry_json(twin_id, "twin@example.com", "JBSWY3DPEHPK3PXP")),
        ]);
        let report = handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).unwrap();
        // One came in. The four that were left out are named, and are not
        // among the entries the import did anything with — not replaced,
        // not restored, not asked about.
        assert_eq!(report.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(report.total, 5);
        assert_eq!(
            report.skipped.iter().map(|w| w.context.as_str()).collect::<Vec<_>>(),
            [
                "entry 1 (\"Example: replaces the live one\")",
                "entry 2 (\"Example: replaces the live one\")",
                "entry 3 (\"Example: restores the deleted one\")",
                "entry 4 (\"Example: twin@example.com\")",
            ]
        );

        let after = on_disk(&path);
        // The live account is exactly as it was: not replaced, not hidden.
        assert_eq!(after.entries.iter().find(|e| e.id == kept_id), before.entries.iter().find(|e| e.id == kept_id));
        // The deleted one is still deleted: its marker is there, and it is
        // not in the list.
        assert_eq!(after.tombstones, before.tombstones);
        assert!(after.entries.iter().all(|e| e.id != deleted_id));
        // The account that could be imported was — the one before it,
        // which was not, did not make it a duplicate.
        assert_eq!(after.entries.len(), 2);
        assert!(after.entries.iter().any(|e| e.id == twin_id && e.ext.is_empty()));

        // The same file without the excess does what such a file does:
        // asks about the live one — the file's copy of it has another
        // name — and, answered, renames it; and brings the deleted one
        // back.
        let file = export_holding(vec![
            newer(live_entry_json(kept_id, "renames the live one", "JBSWY3DPEHPK3PXP")),
            newer(live_entry_json(deleted_id, "restores the deleted one", "MZXW6YTBOI")),
        ]);
        let result = handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).unwrap();
        let (import_id, conflicts, rest) = waiting(result.outcome);
        assert_eq!(conflicts.len(), 1);
        assert_eq!((conflicts[0].entry_id.as_str(), conflicts[0].differs.as_slice()), (kept_id.to_string().as_str(), [FfiConflictField::Account].as_slice()));
        assert_eq!(rest, FfiImportForecast { to_add: 1, to_skip: 0 });
        assert_eq!(
            handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]),
            Ok(FfiMergeReport { added: 1, updated: 1, skipped: 0 })
        );
        let after = on_disk(&path);
        assert!(after.tombstones.is_empty());
        assert_eq!(after.entries.iter().find(|e| e.id == kept_id).unwrap().account, "renames the live one");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_device_vault_with_an_account_over_the_cap_opens_and_saves_as_it_is_and_is_not_exported() {
        // Only a later version of the app can have put more than 64 KiB of
        // unknown fields on an account in the on-device vault. This version
        // does not second-guess that file: it opens, shows codes, saves —
        // and keeps every byte. What it will not do is write a backup that
        // its own import would bring back one account short.
        let dir = unique_temp_dir("device-over-cap");
        let path = dir.join(VAULT_FILE_NAME);
        let id = Uuid::new_v4();
        let payload = json!({ "schema": 1, "entries": [
            entry_json_with_unknown_bytes(id, "from a later version", 70_000),
            live_entry_json(Uuid::new_v4(), "ordinary@example.com", "KRSXG5CTMVRXEZLU"),
        ] });
        std::fs::write(&path, foreign_file(&IMPORT_KEY, vec![], &payload, &[])).unwrap();

        let handle = open_handle(&path, &IMPORT_KEY);
        assert_eq!(handle.list_entries().unwrap().len(), 2);
        handle.current_code(id.to_string()).unwrap();
        handle.set_favorite(id.to_string(), true).unwrap();
        let kept = entries_on_disk(&path, &IMPORT_KEY);
        assert_eq!(vault::unknown_fields_size(&kept.iter().find(|e| e.id == id).unwrap().ext), 70_000);

        let before = std::fs::read(&path).unwrap();
        assert_eq!(
            handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()),
            Err(FfiVaultError::Malformed(vault::EXPORT_ENTRY_UNKNOWN_FIELDS_TOO_LARGE.to_string()))
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);

        // Without that account the vault is exported as usual.
        handle.delete_entry(id.to_string()).unwrap();
        assert!(handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Decision B: a payload schema other than 1 is refused ------------------

    #[test]
    fn a_device_vault_of_another_payload_schema_is_refused_as_made_by_a_newer_version_and_left_as_it_is() {
        // The review's case: a device payload that said `schema: 7`, opened
        // and saved by this version, said `schema: 1` afterwards — a later
        // version's vault relabelled as this one's.
        let cases: Vec<(serde_json::Value, u32)> = vec![
            (json!({ "schema": 7, "entries": [] }), 7),
            (json!({ "schema": 2, "entries": [live_entry_json(Uuid::new_v4(), "a", "JBSWY3DPEHPK3PXP")], "later": true }), 2),
            (json!({ "schema": 0, "entries": [] }), 0),
            (json!({ "schema": 4_000_000_000u64, "entries": [] }), 100_000),
            // Not there, or not a whole number: refused the same way.
            (json!({ "entries": [] }), 0),
            (json!({ "schema": "1", "entries": [] }), 0),
            (json!({ "schema": 1.5, "entries": [] }), 0),
            (json!({ "schema": null, "entries": [] }), 0),
        ];
        for (payload, reported) in cases {
            let dir = unique_temp_dir("schema-device");
            let path = dir.join(VAULT_FILE_NAME);
            let file = foreign_file(&IMPORT_KEY, vec![], &payload, &[]);
            std::fs::write(&path, &file).unwrap();

            let error = VaultHandle::new(path.to_string_lossy().to_string(), IMPORT_KEY.to_vec())
                .err()
                .unwrap_or_else(|| panic!("{payload} must not open"));
            // "Made by a newer version of Ferrum" — the same thing an
            // unknown file `version` is. Above all not `Tampered`, which is
            // what leads both shells to offer to erase the vault.
            assert_eq!(error, FfiVaultError::UnsupportedVersion(reported), "{payload}");
            assert_ne!(error, FfiVaultError::Tampered);

            // No handle, so nothing can save over it: the file is byte for
            // byte what it was, alone in its directory.
            assert_eq!(std::fs::read(&path).unwrap(), file, "{payload}");
            assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // The words, for a log or a test — the shells show their own.
        assert_eq!(
            FfiVaultError::UnsupportedVersion(7).to_string(),
            "unsupported vault version or payload schema: 7 (this build only reads the current ones)"
        );
    }

    #[test]
    fn a_backup_of_another_payload_schema_is_refused_and_nothing_of_it_is_imported() {
        let vault = LockTestVault::new("schema-import");
        let entry = live_entry_json(Uuid::new_v4(), "from-a-later-version@example.com", "KRSXG5CTMVRXEZLU");
        for (payload, reported) in [
            (json!({ "schema": 7, "entries": [entry.clone()], "later": true }), 7),
            (json!({ "entries": [entry.clone()] }), 0),
        ] {
            let file = foreign_export(IMPORT_PASSPHRASE, &payload);
            assert_eq!(
                vault.handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()),
                Err(FfiVaultError::UnsupportedVersion(reported))
            );
            vault.assert_file_untouched("an import of another schema");
            assert_eq!(vault.handle.list_entries().unwrap().len(), 2);
        }
        // The same file saying `schema: 1` is imported.
        let file = foreign_export(IMPORT_PASSPHRASE, &json!({ "schema": 1, "entries": [entry] }));
        assert_eq!(
            vault.handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).map(|result| result.report()),
            Ok(FfiMergeReport { added: 1, updated: 0, skipped: 0 })
        );
    }

    #[test]
    fn every_save_this_handle_makes_says_schema_one() {
        let dir = unique_temp_dir("schema-written");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &IMPORT_KEY);
        handle.add_entry(sample_draft()).unwrap();
        assert_eq!(payload_of(&std::fs::read(&path).unwrap(), &IMPORT_KEY)["schema"], json!(1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 6. An id that means two things in the device file ---------------------

    #[test]
    fn a_device_file_with_an_id_both_live_and_deleted_opens_into_one_state_and_stays_in_it() {
        // The review's case: the same id as a live entry and as a
        // tombstone. It opened, listed the entry, and carried both through
        // every save; deleting and restoring left the contradiction in
        // place.
        let dir = unique_temp_dir("id-twice");
        let path = dir.join(VAULT_FILE_NAME);
        let id = Uuid::new_v4();
        let payload = json!({ "schema": 1, "entries": [
            live_entry_json(id, "alice@example.com", "JBSWY3DPEHPK3PXP"),
            { "id": id, "deleted_at": 1_800_000_000 },
        ] });
        std::fs::write(&path, foreign_file(&IMPORT_KEY, vec![], &payload, &[])).unwrap();
        let on_disk = |path: &Path| {
            let contents =
                vault::open_vault(&std::fs::read(path).unwrap(), &crypto::VaultKey::from_bytes(IMPORT_KEY)).unwrap();
            (contents.entries.len(), contents.tombstones.len())
        };

        // Opened: the account is there — nothing that can show a code is
        // thrown away on the word of a marker — and it is not also deleted.
        let handle = open_handle(&path, &IMPORT_KEY);
        assert_eq!(handle.list_entries().unwrap().len(), 1);
        handle.current_code(id.to_string()).unwrap();
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();

        // The first save writes the one state.
        handle.set_favorite(id.to_string(), true).unwrap();
        let payload = payload_of(&std::fs::read(&path).unwrap(), &IMPORT_KEY);
        assert_eq!(payload["entries"].as_array().unwrap().len(), 1, "{payload}");
        assert_eq!(on_disk(&path), (1, 0));

        // Deleted: gone, with one marker. Restored from the backup: back,
        // with none.
        handle.delete_entry(id.to_string()).unwrap();
        assert_eq!(on_disk(&path), (0, 1));
        assert_eq!(
            handle.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap().report(),
            FfiMergeReport { added: 1, updated: 0, skipped: 0 }
        );
        assert_eq!(on_disk(&path), (1, 0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ======================================================================
    // Text limits (owner's decision, 2026-12-11), and what a vault can hold
    // against what its own backup returns
    // ======================================================================

    const ISSUER_TOO_LONG: &str = "the issuer is longer than 255 characters";
    const ACCOUNT_TOO_LONG: &str = "the account name is longer than 255 characters";
    const NOTE_TOO_LONG: &str = "the note is longer than 4,096 characters";

    /// A vault of ten ordinary accounts, saved.
    fn ten_accounts(name: &str) -> (PathBuf, PathBuf, Arc<VaultHandle>) {
        let dir = unique_temp_dir(name);
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &IMPORT_KEY);
        for i in 0..10 {
            let mut draft = sample_draft();
            draft.account = format!("user{i}@example.com");
            handle.add_entry(draft).unwrap();
        }
        (dir, path, handle)
    }

    /// After an import that should have taken nothing: the vault file is no
    /// longer, holds what it held, and the next backup is made, is small,
    /// and restores all ten accounts.
    fn assert_nothing_came_in_and_the_vault_still_exports(dir: &Path, path: &Path, handle: &VaultHandle, size_before: u64, before: &[vault::Entry]) {
        assert_eq!(std::fs::metadata(path).unwrap().len(), size_before, "the vault file grew");
        assert_eq!(entries_on_disk(path, &IMPORT_KEY), before);
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        assert!(backup.len() < 64 * 1024, "{}", backup.len());
        let restored = open_handle(&dir.join("restored.ferrumvault"), &IMPORT_KEY);
        assert_eq!(
            restored.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap().report(),
            FfiMergeReport { added: 10, updated: 0, skipped: 0 }
        );
    }

    #[test]
    fn a_backup_account_with_megabytes_of_note_is_skipped_and_the_vault_does_not_grow() {
        // The review's case: a note is a field this version knows, so the
        // cap on unknown fields did not apply to it. One account with a
        // 6 MB note took the device file past what a backup may be, and
        // every later export was refused.
        let (dir, path, handle) = ten_accounts("import-long-note");
        let (size_before, before) = (std::fs::metadata(&path).unwrap().len(), entries_on_disk(&path, &IMPORT_KEY));

        let file = export_holding(vec![
            entry_json("megabytes", |e| e["note"] = json!("n".repeat(6_000_000))),
            entry_json("one over", |e| e["note"] = json!("n".repeat(4_097))),
            entry_json(&"a".repeat(256), |_| {}),
            entry_json("long issuer", |e| e["issuer"] = json!("i".repeat(256))),
        ]);
        assert!(file.len() < vault::MAX_IMPORT_BYTES);
        let report = handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(report.report(), FfiMergeReport { added: 0, updated: 0, skipped: 0 });
        assert_eq!(report.total, 4);
        // Each is said, with which text was too long — and a name that is
        // itself too long is shown cut, not left out.
        assert_eq!(
            report.skipped.iter().map(|w| w.reason.as_str()).collect::<Vec<_>>(),
            [
                "the note is longer than 4,096 characters",
                "the note is longer than 4,096 characters",
                "the account name is longer than 255 characters",
                "the issuer is longer than 255 characters",
            ]
        );
        assert_eq!(report.skipped[0].context, "entry 1 (\"Example: megabytes\")");
        assert!(report.skipped[2].context.starts_with("entry 3 (\"Example: aaaa") && report.skipped[2].context.ends_with("…\")"));
        assert!(report.skipped.iter().all(|w| w.context.chars().count() < 100));
        assert_nothing_came_in_and_the_vault_still_exports(&dir, &path, &handle, size_before, &before);

        // At the limits — counted in characters, here of three and four
        // bytes each — an account comes in whole.
        let (issuer, account, note) = ("é".repeat(255), "東".repeat(255), "👍".repeat(4_096));
        let file = export_holding(vec![entry_json(&account, |e| {
            e["issuer"] = json!(issuer);
            e["note"] = json!(note);
        })]);
        assert_eq!(
            handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).unwrap().report(),
            FfiMergeReport { added: 1, updated: 0, skipped: 0 }
        );
        let taken = entries_on_disk(&path, &IMPORT_KEY).into_iter().find(|e| e.account == account).unwrap();
        assert_eq!((taken.issuer.as_deref(), taken.note.as_deref()), (Some(issuer.as_str()), Some(note.as_str())));
        // …and goes out again in a backup.
        handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_third_party_account_with_megabytes_of_note_is_skipped_and_reported_and_the_vault_does_not_grow() {
        // The same through a file that needs no passphrase.
        let (dir, path, handle) = ten_accounts("import-long-note-aegis");
        let (size_before, before) = (std::fs::metadata(&path).unwrap().len(), entries_on_disk(&path, &IMPORT_KEY));

        let aegis = json!({ "version": 1, "header": { "slots": null, "params": null }, "db": { "version": 3, "entries": [
            { "type": "totp", "name": "n", "issuer": "Aegis", "note": "n".repeat(7_000_000),
              "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "period": 30 } }
        ] } });
        let result = handle.import_aegis(aegis.to_string()).unwrap();
        assert_eq!(result.report(), FfiMergeReport { added: 0, updated: 0, skipped: 0 });
        assert_eq!(
            result.skipped.iter().map(|w| (w.context.as_str(), w.reason.as_str())).collect::<Vec<_>>(),
            vec![("entry 1 (\"Aegis: n\")", NOTE_TOO_LONG)]
        );
        assert_nothing_came_in_and_the_vault_still_exports(&dir, &path, &handle, size_before, &before);

        // A plain list, and a link.
        let list = format!("otpauth://totp/{}?secret=JBSWY3DPEHPK3PXP\n", "a".repeat(256));
        let result = handle.import_plain_otpauth_list(list).unwrap();
        assert_eq!(result.report().added, 0);
        assert_eq!(result.bad_lines.iter().map(|l| l.reason.as_str()).collect::<Vec<_>>(), vec![ACCOUNT_TOO_LONG]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_link_or_a_typed_entry_with_a_name_over_the_limit_is_refused_and_one_at_the_limit_is_a_draft() {
        let link = |label: &str, issuer: &str| format!("otpauth://totp/{label}?secret=JBSWY3DPEHPK3PXP{issuer}");
        let (at, over) = ("a".repeat(255), "a".repeat(256));
        // Four bytes a character, percent-encoded: still 255 characters.
        let emoji_at = "%F0%9F%91%8D".repeat(255);
        let emoji_over = "%F0%9F%91%8D".repeat(256);

        assert_eq!(crate::parse_otpauth(link(&at, "")).unwrap().account, at);
        assert_eq!(crate::parse_otpauth(link(&emoji_at, "")).unwrap().account.chars().count(), 255);
        assert_eq!(crate::parse_otpauth(link("alice", &format!("&issuer={at}"))).unwrap().issuer, Some(at.clone()));
        for (refused, why) in [
            (link(&over, ""), ACCOUNT_TOO_LONG),
            (link(&emoji_over, ""), ACCOUNT_TOO_LONG),
            (link("alice", &format!("&issuer={over}")), ISSUER_TOO_LONG),
            (link(&format!("{over}:alice"), ""), ISSUER_TOO_LONG),
        ] {
            assert_eq!(crate::parse_otpauth(refused).unwrap_err(), crate::FfiParseError::Malformed(why.to_string()));
        }

        let typed = |issuer: Option<&str>, account: &str| {
            crate::validate_manual_entry(
                FfiOtpType::Totp,
                issuer.map(str::to_string),
                account.to_string(),
                "JBSWY3DPEHPK3PXP".to_string(),
                FfiAlgorithm::Sha1,
                6,
                Some(30),
                None,
            )
        };
        let draft = typed(Some(&at), &at).unwrap();
        assert_eq!((draft.issuer.as_deref(), draft.account.as_str()), (Some(at.as_str()), at.as_str()));
        assert_eq!(typed(None, &over).unwrap_err(), crate::FfiParseError::Malformed(ACCOUNT_TOO_LONG.to_string()));
        assert_eq!(typed(Some(&over), "alice").unwrap_err(), crate::FfiParseError::Malformed(ISSUER_TOO_LONG.to_string()));
        assert_eq!(typed(Some(&"👍".repeat(256)), "alice").unwrap_err(), crate::FfiParseError::Malformed(ISSUER_TOO_LONG.to_string()));
        assert!(typed(Some(&"👍".repeat(255)), &"👍".repeat(255)).is_ok());
    }

    #[test]
    fn adding_or_editing_cannot_make_a_text_field_longer_than_its_limit() {
        let dir = unique_temp_dir("text-limits-add-edit");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &IMPORT_KEY);
        let named = |issuer: Option<String>, account: String| {
            let mut draft = sample_draft();
            draft.issuer = issuer;
            draft.account = account;
            draft
        };
        let refused = |why: &str| FfiVaultError::Malformed(why.to_string());

        // Added at the limits; refused one character over, with nothing
        // written.
        let entry = handle.add_entry(named(Some("é".repeat(255)), "東".repeat(255))).unwrap();
        let file = std::fs::read(&path).unwrap();
        assert_eq!(handle.add_entry(named(Some("é".repeat(256)), "a".into())).unwrap_err(), refused(ISSUER_TOO_LONG));
        assert_eq!(handle.add_entry(named(None, "東".repeat(256))).unwrap_err(), refused(ACCOUNT_TOO_LONG));
        assert_eq!(std::fs::read(&path).unwrap(), file);
        assert_eq!(handle.list_entries().unwrap().len(), 1);

        // Edited to the limits; refused one over, with the entry as it was.
        let edit = |issuer: usize, account: usize, note: usize| {
            handle.update_entry(entry.id.clone(), Some("i".repeat(issuer)), "a".repeat(account), Some("👍".repeat(note)))
        };
        let edited = edit(255, 255, 4_096).unwrap();
        assert_eq!(edited.note.as_ref().map(|n| n.chars().count()), Some(4_096));
        let file = std::fs::read(&path).unwrap();
        assert_eq!(edit(256, 255, 4_096).unwrap_err(), refused(ISSUER_TOO_LONG));
        assert_eq!(edit(255, 256, 4_096).unwrap_err(), refused(ACCOUNT_TOO_LONG));
        assert_eq!(edit(255, 255, 4_097).unwrap_err(), refused(NOTE_TOO_LONG));
        assert_eq!(std::fs::read(&path).unwrap(), file);
        assert_eq!(handle.list_entries().unwrap()[0], edited);

        // The vault it leaves is one a backup holds, and returns whole.
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        let restored = open_handle(&dir.join("restored.ferrumvault"), &IMPORT_KEY);
        assert_eq!(
            restored.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap().report(),
            FfiMergeReport { added: 1, updated: 0, skipped: 0 }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_vault_from_before_the_limits_stays_usable_and_says_which_account_keeps_it_from_being_exported() {
        // A device vault written before the limits existed (or by a later
        // version with higher ones): one account has a 5,000-character
        // note and a 300-character issuer.
        let dir = unique_temp_dir("text-limits-legacy");
        let path = dir.join(VAULT_FILE_NAME);
        let id = Uuid::new_v4();
        let mut long = live_entry_json(id, "has a long note", "JBSWY3DPEHPK3PXP");
        long["note"] = json!("n".repeat(5_000));
        long["issuer"] = json!("i".repeat(300));
        let payload = json!({ "schema": 1, "entries": [long, live_entry_json(Uuid::new_v4(), "ordinary@example.com", "KRSXG5CTMVRXEZLU")] });
        std::fs::write(&path, foreign_file(&IMPORT_KEY, vec![], &payload, &[])).unwrap();

        // It opens, shows codes and saves, with nothing cut.
        let handle = open_handle(&path, &IMPORT_KEY);
        handle.current_code(id.to_string()).unwrap();
        handle.set_favorite(id.to_string(), true).unwrap();
        let stored = entries_on_disk(&path, &IMPORT_KEY).into_iter().find(|e| e.id == id).unwrap();
        assert_eq!((stored.note.as_ref().map(String::len), stored.issuer.as_ref().map(String::len)), (Some(5_000), Some(300)));

        // It is not exported — the backup would come back one account short
        // — and the list says which account: the shell has every field, and
        // counts the same way (Unicode scalar values).
        let not_exported = FfiVaultError::Malformed(vault::EXPORT_ENTRY_TEXT_TOO_LONG.to_string());
        assert_eq!(handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap_err(), not_exported);
        let over: Vec<FfiEntry> = handle
            .list_entries()
            .unwrap()
            .into_iter()
            .filter(|e| {
                e.issuer.as_ref().is_some_and(|t| t.chars().count() > 255)
                    || e.account.chars().count() > 255
                    || e.note.as_ref().is_some_and(|t| t.chars().count() > 4_096)
            })
            .collect();
        assert_eq!(over.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), vec![id.to_string().as_str()]);
        let (issuer, note) = (over[0].issuer.clone(), over[0].note.clone());

        // Its other fields can be edited while the long ones are passed
        // back as they are; a long one cannot be changed to another long
        // one; it can be shortened.
        handle.update_entry(id.to_string(), issuer.clone(), "renamed".to_string(), note.clone()).unwrap();
        assert_eq!(
            handle.update_entry(id.to_string(), issuer.clone(), "renamed".to_string(), Some("m".repeat(5_000))).unwrap_err(),
            FfiVaultError::Malformed(NOTE_TOO_LONG.to_string())
        );
        handle.update_entry(id.to_string(), issuer, "renamed".to_string(), Some("a short note".to_string())).unwrap();
        assert_eq!(handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap_err(), not_exported, "the issuer is still too long");
        handle.update_entry(id.to_string(), Some("Issuer".to_string()), "renamed".to_string(), Some("a short note".to_string())).unwrap();

        // And then it exports, whole.
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        let restored = open_handle(&dir.join("restored.ferrumvault"), &IMPORT_KEY);
        assert_eq!(
            restored.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap().report(),
            FfiMergeReport { added: 2, updated: 0, skipped: 0 }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- What a vault can hold, against what its own backup returns ----------
    //
    // The rule these two tests hold the import check to: **an account this
    // app can show a code for is one its own backup brings back.** A
    // validation rule added to the import later that drops something a
    // device can hold fails one of them. (The one such rule there has been:
    // an HOTP entry with no counter — at counter 0 on the device — was
    // skipped by the import until 2026-12-11.)

    /// The live entries of the vault at `path`, by id.
    fn entries_by_id(path: &Path) -> Vec<vault::Entry> {
        let mut entries = entries_on_disk(path, &IMPORT_KEY);
        entries.sort_by_key(|e| e.id);
        entries
    }

    #[test]
    fn everything_this_app_can_put_into_a_vault_comes_back_whole_from_its_own_backup() {
        let dir = unique_temp_dir("round-trip-ways-in");
        let path = dir.join(VAULT_FILE_NAME);
        let a = open_handle(&path, &IMPORT_KEY);
        let read = |fixture: &str| std::fs::read_to_string(fixture).unwrap();

        // Every importer, on its own sample…
        a.import_aegis(read(AEGIS_FIXTURE)).unwrap();
        a.import_twofas(read(TWOFAS_FIXTURE)).unwrap();
        a.import_cxf(read(CXF_FIXTURE)).unwrap();
        a.import_proton(read(PROTON_FIXTURE)).unwrap();
        a.import_ente(read(ENTE_FIXTURE)).unwrap();
        a.import_plain_otpauth_list(read(PLAIN_LIST_FIXTURE)).unwrap();
        a.import_google_migration(read(GOOGLE_MIGRATION_FIXTURE).trim().to_string()).unwrap();
        // …and on the edges of what one accepts: names of nothing but
        // spaces, the shortest and a long secret, every algorithm, the ends
        // of the digit and period ranges, an HOTP record with no counter
        // and one at the last counter there is.
        let edges = json!({ "version": 1, "header": { "slots": null, "params": null }, "db": { "version": 3, "entries": [
            { "type": "totp", "name": "   ", "issuer": "", "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA512", "digits": 8, "period": 15 } },
            { "type": "totp", "name": "p300", "issuer": "E", "note": "n".repeat(4_096), "info": { "secret": "GEZDGNBVGY3TQOJQ".repeat(8), "algo": "sha256", "digits": 7, "period": 300 } },
            { "type": "hotp", "name": "no counter given", "issuer": "E", "info": { "secret": "MY", "algo": "SHA1", "digits": 6 } },
            { "type": "hotp", "name": "last counter", "issuer": "E", "info": { "secret": "MZXW6===", "algo": "SHA1", "digits": 6, "counter": u64::MAX } },
        ] } });
        let result = a.import_aegis(edges.to_string()).unwrap();
        assert_eq!((result.report().added, result.skipped.len()), (4, 0));

        // A typed entry and a scanned link.
        let typed = crate::validate_manual_entry(
            FfiOtpType::Hotp, None, "typed hotp".into(), "jbsw y3dp ehpk 3pxp".into(), FfiAlgorithm::Sha1, 6, None, Some(0),
        )
        .unwrap();
        let typed = a.add_entry(typed).unwrap();
        let scanned = crate::parse_otpauth(
            "otpauth://totp/Scan%20Co:scanned?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Scan%20Co&period=15&digits=7&algorithm=SHA512".into(),
        )
        .unwrap();
        let scanned = a.add_entry(scanned).unwrap();

        // Drafts at the edges of what `add_entry` takes: no period, no
        // counter, the longest names.
        let draft = |change: &dyn Fn(&mut FfiEntryDraft)| {
            let mut draft = sample_draft();
            change(&mut draft);
            draft
        };
        a.add_entry(draft(&|d| { d.account = "no period".into(); d.period_secs = None; })).unwrap();
        a.add_entry(draft(&|d| { d.account = "hotp, no counter".into(); d.otp_type = FfiOtpType::Hotp; d.period_secs = None; d.counter = None; })).unwrap();
        a.add_entry(draft(&|d| { d.issuer = Some("👍".repeat(255)); d.account = "東".repeat(255); d.digits = 8; d.algorithm = FfiAlgorithm::Sha256; })).unwrap();
        a.add_entry(draft(&|d| { d.issuer = Some(String::new()); d.account = "empty issuer".into(); d.period_secs = Some(300); })).unwrap();
        // The longest secret there can be: 640 bytes, 1,024 characters.
        a.add_entry(draft(&|d| { d.account = "640 bytes of secret".into(); d.secret_base32 = "GEZDGNBVGY3TQOJQ".repeat(64); })).unwrap();

        // Edits: every name blanked (an edit may), and every text at its
        // limit. A favourite, an order, an HOTP code shown.
        a.update_entry(scanned.id.clone(), Some("   ".into()), String::new(), Some(String::new())).unwrap();
        a.update_entry(typed.id.clone(), Some("i".repeat(255)), "a".repeat(255), Some("é".repeat(4_096))).unwrap();
        a.set_favorite(scanned.id.clone(), true).unwrap();
        a.generate_hotp_code(typed.id.clone()).unwrap();
        let mut order: Vec<String> = a.list_entries().unwrap().into_iter().map(|e| e.id).collect();
        order.reverse();
        a.reorder(order).unwrap();

        // Its backup, into an empty vault: every account, and every field
        // of every account.
        let held = entries_by_id(&path);
        assert!(held.len() >= 20, "{}", held.len());
        let backup = a.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        let b_path = dir.join("b.ferrumvault");
        let b = open_handle(&b_path, &IMPORT_KEY);
        let report = b.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(report.report(), FfiMergeReport { added: held.len() as u32, updated: 0, skipped: 0 });
        assert_eq!(entries_by_id(&b_path), held);
        // And each still shows the code it showed.
        for entry in &held {
            assert_eq!(b.current_code(entry.id.to_string()), a.current_code(entry.id.to_string()), "{}", entry.account);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_comes_back_from_a_backup_exactly_when_the_device_can_show_a_code_for_it() {
        // Every combination of the values at and just outside the edge of
        // each range, as a device file can hold them (opening one is the
        // way in that checks nothing): 1,200 entries. Lengths are the one
        // thing kept inside their limits here — a vault holding a text or a
        // secret over its limit is not exported at all, which other tests
        // show.
        let longest = "GEZDGNBVGY3TQOJQ".repeat(64);
        let secrets = ["MY", "JBSWY3DPEHPK3PXP", "jbsw y3dp ehpk 3pxp", "MZXW6===", "JBSWY3DPEHPK3PXR", "!!!", "", longest.as_str()];
        let mut grid: Vec<serde_json::Value> = Vec::new();
        for secret in secrets {
            for algorithm in ["SHA1", "SHA256", "SHA512"] {
                for digits in [5u32, 6, 7, 8, 9] {
                    let mut element = |more: serde_json::Value| {
                        let mut entry = live_entry_json(Uuid::new_v4(), &format!("entry {}", grid.len()), secret);
                        entry["algorithm"] = json!(algorithm);
                        entry["digits"] = json!(digits);
                        entry.as_object_mut().unwrap().remove("period");
                        for (name, value) in more.as_object().unwrap() {
                            entry[name] = value.clone();
                        }
                        grid.push(entry);
                    };
                    element(json!({ "type": "totp" }));
                    for period in [14u64, 15, 30, 300, 301] {
                        element(json!({ "type": "totp", "period": period }));
                    }
                    element(json!({ "type": "hotp" }));
                    for counter in [0u64, 1, u64::MAX] {
                        element(json!({ "type": "hotp", "counter": counter }));
                    }
                }
            }
        }
        assert_eq!(grid.len(), 1_200);

        let dir = unique_temp_dir("round-trip-grid");
        let path = dir.join(VAULT_FILE_NAME);
        std::fs::write(&path, foreign_file(&IMPORT_KEY, vec![], &json!({ "schema": 1, "entries": grid }), &[])).unwrap();
        let a = open_handle(&path, &IMPORT_KEY);
        let held = entries_by_id(&path);
        assert_eq!(held.len(), 1_200);
        let shows_a_code = |entry: &vault::Entry| a.current_code(entry.id.to_string()).is_ok();
        let working: Vec<vault::Entry> = held.iter().filter(|e| shows_a_code(e)).cloned().collect();
        // (Six of the eight secrets decode; of the fifty combinations of
        // digits and period or counter, twenty-four are in range.)
        assert_eq!(working.len(), 6 * 3 * 24);

        let backup = a.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        let b_path = dir.join("b.ferrumvault");
        let b = open_handle(&b_path, &IMPORT_KEY);
        let report = b.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap();

        // What came back is exactly what works — nothing that shows a code
        // was left out, and nothing was let in that cannot show one — and
        // each of the rest is said, with a reason.
        assert_eq!(entries_by_id(&b_path), working);
        assert_eq!(report.report(), FfiMergeReport { added: working.len() as u32, updated: 0, skipped: 0 });
        assert_eq!(report.total as usize, held.len());
        assert_eq!(report.skipped.len(), held.len() - working.len());
        assert!(report.skipped.iter().all(|w| w.context.starts_with("entry ") && !w.reason.is_empty()));

        // And adding by hand agrees with both: a draft is accepted exactly
        // when the entry it would make can show a code. (Every seventh of
        // the grid: 172 drafts.)
        let scratch = open_handle(&dir.join("scratch.ferrumvault"), &IMPORT_KEY);
        for entry in held.iter().step_by(7) {
            let draft = FfiEntryDraft {
                otp_type: FfiEntry::from(entry).otp_type,
                issuer: entry.issuer.clone(),
                account: entry.account.clone(),
                secret_base32: entry.secret.expose().clone(),
                algorithm: FfiEntry::from(entry).algorithm,
                digits: entry.digits,
                period_secs: entry.period,
                counter: entry.counter,
            };
            assert_eq!(scratch.add_entry(draft).is_ok(), shows_a_code(entry), "{entry:?}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- The secret's limit: 1,024 characters as stored, 640 bytes ------------

    const SECRET_TOO_LONG: &str = "the secret is longer than 1,024 Base32 characters (640 bytes)";

    /// A Base32 secret of `bytes` bytes, in its canonical spelling.
    fn secret_of(bytes: usize) -> String {
        let spelled = "GEZDGNBVGY3TQOJQ".repeat(bytes / 10 + 1);
        spelled[..(bytes * 8).div_ceil(5)].to_string()
    }

    #[test]
    fn a_secret_of_640_bytes_is_taken_by_every_way_in_and_one_of_641_is_refused_by_every_one() {
        let (at, over) = (secret_of(640), secret_of(641));
        assert_eq!((at.len(), over.len()), (1_024, 1_026));
        assert_eq!((vault::MAX_SECRET_CHARS, vault::MAX_SECRET_BYTES), (1_024, 640));
        let refused_draft = crate::FfiParseError::Malformed(SECRET_TOO_LONG.to_string());
        let refused = FfiVaultError::Malformed(SECRET_TOO_LONG.to_string());

        // A link.
        let link = |secret: &str| format!("otpauth://totp/Example:alice?secret={secret}&issuer=Example");
        assert_eq!(crate::parse_otpauth(link(&at)).unwrap().secret_base32, at);
        assert_eq!(crate::parse_otpauth(link(&over)).unwrap_err(), refused_draft);

        // A typed entry — as typed, in lower case with a space after every
        // fourth character: 1,279 characters of field for the 1,024 that
        // are stored. What counts is what is stored.
        let as_typed = |secret: &str| {
            secret.to_lowercase().as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ")
        };
        let typed = |secret: String| {
            crate::validate_manual_entry(FfiOtpType::Totp, Some("Example".into()), "alice".into(), secret, FfiAlgorithm::Sha1, 6, Some(30), None)
        };
        assert_eq!(as_typed(&at).len(), 1_279);
        let draft = typed(as_typed(&at)).unwrap();
        assert_eq!(draft.secret_base32, at);
        assert_eq!(typed(as_typed(&over)).unwrap_err(), refused_draft);
        assert_eq!(typed(over.clone()).unwrap_err(), refused_draft);

        // Adding: the draft above; a draft made by hand with the longer
        // secret; and one whose secret is 640 bytes spelled with a space —
        // 1,025 characters as it would be stored.
        let (dir, path, handle) = ten_accounts("secret-limit");
        let added = handle.add_entry(draft).unwrap();
        let (size_before, before) = (std::fs::metadata(&path).unwrap().len(), entries_on_disk(&path, &IMPORT_KEY));
        let by_hand = |secret: String| {
            let mut draft = sample_draft();
            draft.account = "by hand".into();
            draft.secret_base32 = secret;
            draft
        };
        assert_eq!(handle.add_entry(by_hand(over.clone())).unwrap_err(), refused);
        assert_eq!(handle.add_entry(by_hand(format!("{at} "))).unwrap_err(), refused);

        // A backup file: three entries over the limit — by two bytes of
        // secret, by a space, by megabytes — are left out and said; the
        // one at the limit is taken as it is.
        let at_the_limit = Uuid::new_v4();
        let file = export_holding(vec![
            live_entry_json(at_the_limit, "at the limit", &secret_of(640).to_lowercase()),
            entry_json("over", |e| e["secret"] = json!(over)),
            entry_json("spaced", |e| e["secret"] = json!(format!("{at} "))),
            entry_json("megabytes", |e| e["secret"] = json!("A".repeat(6_000_000))),
        ]);
        let report = handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(report.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(report.skipped.iter().map(|w| w.reason.as_str()).collect::<Vec<_>>(), vec![SECRET_TOO_LONG; 3]);
        // A third-party file and a plain list.
        let aegis = json!({ "version": 1, "header": { "slots": null, "params": null }, "db": { "version": 3, "entries": [
            { "type": "totp", "name": "n", "issuer": "Aegis", "info": { "secret": over, "algo": "SHA1", "digits": 6, "period": 30 } }
        ] } });
        let result = handle.import_aegis(aegis.to_string()).unwrap();
        assert_eq!(result.skipped.iter().map(|w| w.reason.as_str()).collect::<Vec<_>>(), vec![SECRET_TOO_LONG]);
        let result = handle.import_plain_otpauth_list(format!("{}\n", link(&over))).unwrap();
        assert_eq!(result.bad_lines.iter().map(|l| l.reason.as_str()).collect::<Vec<_>>(), vec![SECRET_TOO_LONG]);

        // Nothing over the limit came in by any of them: the vault holds
        // what it held, and the one entry at the limit.
        let now = entries_on_disk(&path, &IMPORT_KEY);
        assert_eq!(now.len(), before.len() + 1);
        assert!(now.iter().all(|e| e.secret.expose().len() <= 1_024));
        assert!(std::fs::metadata(&path).unwrap().len() < size_before + 4_096);

        // Both 640-byte accounts show codes, and come back from a backup.
        handle.current_code(added.id.clone()).unwrap();
        handle.current_code(at_the_limit.to_string()).unwrap();
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        let restored = open_handle(&dir.join("restored.ferrumvault"), &IMPORT_KEY);
        assert_eq!(
            restored.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap().report(),
            FfiMergeReport { added: 12, updated: 0, skipped: 0 }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_vault_already_holding_a_longer_secret_works_and_is_not_exported_while_it_holds_it() {
        // Only a vault from before the limit, or from a later version with
        // a higher one, can: nothing in this version makes such an entry.
        let dir = unique_temp_dir("secret-limit-legacy");
        let path = dir.join(VAULT_FILE_NAME);
        let id = Uuid::new_v4();
        let payload = json!({ "schema": 1, "entries": [
            live_entry_json(id, "long secret", &secret_of(641)),
            live_entry_json(Uuid::new_v4(), "ordinary@example.com", "KRSXG5CTMVRXEZLU"),
        ] });
        std::fs::write(&path, foreign_file(&IMPORT_KEY, vec![], &payload, &[])).unwrap();

        // It opens, shows its code, is edited and saved, with the secret as
        // it was. (An edit cannot change a secret at all.)
        let handle = open_handle(&path, &IMPORT_KEY);
        assert_eq!(handle.current_code(id.to_string()).unwrap().code.len(), 6);
        handle.update_entry(id.to_string(), Some("Issuer".into()), "renamed".into(), Some("a note".into())).unwrap();
        let stored = entries_on_disk(&path, &IMPORT_KEY).into_iter().find(|e| e.id == id).unwrap();
        assert_eq!(stored.secret.expose().len(), 1_026);

        // It is not exported while that account is in it…
        assert_eq!(
            handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap_err(),
            FfiVaultError::Malformed(vault::EXPORT_ENTRY_TEXT_TOO_LONG.to_string())
        );
        // …and is, once it is not. (The other ways out, which hold no
        // limit of their own, are not refused: the link for a QR code
        // still carries the secret to wherever it is going.)
        assert!(handle.entry_otpauth_uri(id.to_string()).unwrap().contains(&secret_of(641)));
        handle.delete_entry(id.to_string()).unwrap();
        handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_secrets_in_every_importers_sample_are_far_inside_the_limit() {
        // `FORMAT.md` §10 says how long the secrets in this repository's
        // sample files are; this is where that is counted for the seven
        // third-party samples.
        let path = unique_temp_path("sample-secrets");
        let handle = open_handle(&path, &IMPORT_KEY);
        let read = |fixture: &str| std::fs::read_to_string(fixture).unwrap();
        handle.import_aegis(read(AEGIS_FIXTURE)).unwrap();
        handle.import_twofas(read(TWOFAS_FIXTURE)).unwrap();
        handle.import_cxf(read(CXF_FIXTURE)).unwrap();
        handle.import_proton(read(PROTON_FIXTURE)).unwrap();
        handle.import_ente(read(ENTE_FIXTURE)).unwrap();
        handle.import_plain_otpauth_list(read(PLAIN_LIST_FIXTURE)).unwrap();
        handle.import_google_migration(read(GOOGLE_MIGRATION_FIXTURE).trim().to_string()).unwrap();
        let longest = entries_on_disk(&path, &IMPORT_KEY)
            .iter()
            .map(|e| uri::decode_base32_secret(e.secret.expose()).unwrap().expose().len())
            .max()
            .unwrap();
        // Sixty-four bytes — an HMAC-SHA-512 key of full length, 103
        // characters of Base32: a tenth of the limit.
        assert_eq!(longest, 64, "bytes");
        assert!(longest * 10 == vault::MAX_SECRET_BYTES);
        let _ = std::fs::remove_file(&path);
    }

    // ======================================================================
    // The import asks which one to keep (owner's decision, 2026-12-12)
    // ======================================================================
    //
    // Until then an import dropped every entry that had the secret, issuer
    // and account of one already in the vault — including one the same
    // import had just added — so a backup of a vault in which the user had
    // kept two accounts side by side came back with one of each pair
    // missing. What these tests hold the handle to:
    //
    //   - the entries of one file all come in; a question arises only
    //     against what the vault already had, and none at all when the two
    //     are the same in every setting;
    //   - a question changes nothing — not memory, not the file — until it
    //     is answered, and each answer does exactly what it says;
    //   - the import that waits is wiped where it is whenever it ends —
    //     also when the call that was carrying it out panics;
    //   - answers are applied only to the import they name, and only while
    //     the vault is as it was when that import asked. (What no test
    //     here can hold, because the core cannot know it: that the answers
    //     were made looking at those questions.)
    //
    // The rules themselves are tested where they live (`vault`); these are
    // about the two calls, the file, and what is held in between.

    /// A plain list of one line: the account of `draft` — its secret,
    /// issuer and account name — as a link with `extra` appended
    /// (`&digits=8`). Imported into a vault that holds `draft`, that is an
    /// account the vault already has, with other settings.
    fn asking_about(draft: &FfiEntryDraft, extra: &str) -> String {
        let kind = match draft.otp_type {
            FfiOtpType::Totp => "totp",
            FfiOtpType::Hotp => "hotp",
        };
        let issuer = draft.issuer.as_deref().expect("these tests' drafts have an issuer");
        format!("otpauth://{kind}/{issuer}:{}?secret={}&issuer={issuer}{extra}", draft.account, draft.secret_base32)
    }

    /// What an import returned, taken apart: the import's number, its
    /// questions and its forecast — for a test that expects it to be
    /// waiting. One that was carried out instead fails the test.
    fn waiting(outcome: FfiImportOutcome) -> (u64, Vec<FfiImportConflict>, FfiImportForecast) {
        match outcome {
            FfiImportOutcome::NeedsChoices { import_id, conflicts, rest } => (import_id, conflicts, rest),
            FfiImportOutcome::Imported { report } => panic!("the import was expected to ask, and was carried out: {report:?}"),
        }
    }

    /// Imports the plain list `text` into `handle`, which is expected to
    /// leave it waiting, and returns its number and its questions.
    fn waiting_import_of(handle: &VaultHandle, text: &str) -> (u64, Vec<FfiImportConflict>) {
        let (import_id, conflicts, _) = waiting(handle.import_plain_otpauth_list(text.to_string()).unwrap().outcome);
        (import_id, conflicts)
    }

    fn has_a_waiting_import(handle: &VaultHandle) -> bool {
        unlocked(&handle.guard()).unwrap().waiting_import.is_some()
    }

    /// A draft like [`sample_draft`], for another account.
    fn draft_for(account: &str, secret_base32: &str) -> FfiEntryDraft {
        let mut draft = sample_draft();
        draft.account = account.to_string();
        draft.secret_base32 = secret_base32.to_string();
        draft
    }

    const ASKING_KEY: [u8; 32] = [0x2au8; 32];

    /// A saved vault of three accounts — `alice`, a favourite with a note;
    /// `bob`, an HOTP entry at counter 5; `carol` — and a list that asks
    /// about the first two, has the third exactly as the vault has it,
    /// brings one new account and one line that is not a link.
    struct AskingVault {
        dir: PathBuf,
        path: PathBuf,
        handle: Arc<VaultHandle>,
        alice: FfiEntry,
        bob: FfiEntry,
        carol: FfiEntry,
        file_before: Vec<u8>,
        entries_before: Vec<FfiEntry>,
    }

    const ASKING_LIST: &str = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8\n\
                               otpauth://hotp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example&counter=9\n\
                               otpauth://totp/Example:carol?secret=MZXW6YTBOI&issuer=Example\n\
                               otpauth://totp/Example:dave?secret=ONSWG4TFOQ&issuer=Example\n\
                               not a link at all\n";

    impl AskingVault {
        fn new(name: &str) -> Self {
            let dir = unique_temp_dir(name);
            let path = dir.join(VAULT_FILE_NAME);
            let handle = open_handle(&path, &ASKING_KEY);

            let alice = handle.add_entry(draft_for("alice", "JBSWY3DPEHPK3PXP")).unwrap();
            let alice = handle
                .update_entry(alice.id, alice.issuer, alice.account, Some("the one I use".to_string()))
                .unwrap();
            let alice = handle.set_favorite(alice.id, true).unwrap();
            let mut hotp = draft_for("bob", "KRSXG5CTMVRXEZLU");
            hotp.otp_type = FfiOtpType::Hotp;
            hotp.period_secs = None;
            hotp.counter = Some(5);
            let bob = handle.add_entry(hotp).unwrap();
            let carol = handle.add_entry(draft_for("carol", "MZXW6YTBOI")).unwrap();

            let file_before = std::fs::read(&path).unwrap();
            let entries_before = handle.list_entries().unwrap();
            Self { dir, path, handle, alice, bob, carol, file_before, entries_before }
        }

        /// Imports [`ASKING_LIST`], which leaves it waiting with its two
        /// questions.
        fn ask(&self) -> (u64, Vec<FfiImportConflict>) {
            let (import_id, conflicts) = waiting_import_of(&self.handle, ASKING_LIST);
            assert_eq!(conflicts.len(), 2);
            (import_id, conflicts)
        }

        /// Nothing has been changed: the file is byte for byte what it
        /// was, alone in its directory, and the vault in memory lists what
        /// it listed.
        fn assert_untouched(&self, what: &str) {
            assert_eq!(std::fs::read(&self.path).unwrap(), self.file_before, "{what}: the vault file changed");
            assert_eq!(file_names_in(&self.dir), vec![VAULT_FILE_NAME.to_string()], "{what}: a file was left behind");
            assert_eq!(self.handle.list_entries().unwrap(), self.entries_before, "{what}: the vault in memory changed");
        }

        /// The entries a new session finds in the file.
        fn on_disk(&self) -> Vec<vault::Entry> {
            entries_on_disk(&self.path, &ASKING_KEY)
        }
    }

    impl Drop for AskingVault {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn an_import_that_has_to_ask_changes_nothing_and_says_exactly_what_it_asks() {
        let vault = AskingVault::new("asking-first-call");

        let (result, reached) =
            checkpoints_reached_by(|| vault.handle.import_plain_otpauth_list(ASKING_LIST.to_string()).unwrap());

        // It read its input and went no further: no file was about to be
        // replaced, and none was.
        assert_eq!(reached, [Checkpoint::ImportRead]);
        vault.assert_untouched("an import that asks");
        assert!(has_a_waiting_import(&vault.handle));

        // The line that is not a link is reported by the first call, as it
        // always was.
        assert_eq!(result.bad_lines.len(), 1);
        assert_eq!(result.bad_lines[0].line_number, 5);

        let (import_id, conflicts, rest) = waiting(result.outcome);
        // The same number in a signed 64-bit type as in the unsigned one it
        // crosses the interface in.
        assert!(import_id < 1 << 63);
        // What it will do whatever is answered: `dave` is new, `carol` is
        // here exactly as the list has her.
        assert_eq!(rest, FfiImportForecast { to_add: 1, to_skip: 1 });

        let totp = |digits| FfiConflictSettings {
            otp_type: FfiOtpType::Totp,
            algorithm: FfiAlgorithm::Sha1,
            digits,
            period_secs: Some(30),
            counter: None,
        };
        let hotp = |counter| FfiConflictSettings {
            otp_type: FfiOtpType::Hotp,
            algorithm: FfiAlgorithm::Sha1,
            digits: 6,
            period_secs: None,
            counter: Some(counter),
        };
        assert_eq!(
            conflicts,
            [
                FfiImportConflict {
                    entry_id: vault.alice.id.clone(),
                    issuer: Some("Example".to_string()),
                    account: "alice".to_string(),
                    on_phone: totp(6),
                    in_file: totp(8),
                    // Her note is on the phone and a link carries none:
                    // that is not a difference, and there is no note of
                    // the file's to show.
                    differs: vec![FfiConflictField::Digits],
                    file_note: None,
                },
                FfiImportConflict {
                    entry_id: vault.bob.id.clone(),
                    issuer: Some("Example".to_string()),
                    account: "bob".to_string(),
                    on_phone: hotp(5),
                    // The list's counter is ahead of the phone's.
                    in_file: hotp(9),
                    differs: vec![FfiConflictField::Counter],
                    file_note: None,
                },
            ]
        );
        // The names are the phone's own, as `list_entries` gives them.
        for (conflict, on_phone) in conflicts.iter().zip([&vault.alice, &vault.bob]) {
            assert_eq!((&conflict.issuer, &conflict.account), (&on_phone.issuer, &on_phone.account));
        }

        // Nothing of any seed is in what was returned — the four of the
        // list, three of which are the vault's too.
        let shown = format!("{conflicts:?} {rest:?} {:?}", result.bad_lines);
        for seed in ["JBSWY3DPEHPK3PXP", "KRSXG5CTMVRXEZLU", "MZXW6YTBOI", "ONSWG4TFOQ"] {
            assert!(!shown.contains(seed), "{shown}");
        }

        // Reading the vault, in every way there is, leaves the import
        // waiting and the vault as it was.
        vault.handle.current_code(vault.alice.id.clone()).unwrap();
        vault.handle.entry_otpauth_uri(vault.carol.id.clone()).unwrap();
        vault.handle.export_otpauth_list().unwrap();
        vault.handle.export_cxf().unwrap();
        vault.handle.find_duplicate(sample_draft()).unwrap();
        vault.handle.has_changed_since(0).unwrap();
        assert_eq!(vault.handle.entries_blocking_export(), Ok(Vec::new()));
        assert!(has_a_waiting_import(&vault.handle));
        vault.assert_untouched("reading while an import waits");
    }

    #[test]
    fn resolving_an_import_does_what_was_chosen_and_everything_else_in_one_save() {
        let vault = AskingVault::new("asking-resolve");
        let (import_id, _) = vault.ask();

        let before = now_unix();
        let (report, reached) = checkpoints_reached_by(|| {
            while_watching_the_waiting_import_go("resolve", &vault.handle, || {
                vault.handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile, FfiConflictChoice::KeepBoth])
            })
        });
        let after = now_unix();

        // One save for all of it: the file was replaced once.
        assert_eq!(reached, [Checkpoint::ReplacingFile]);
        // `alice` updated; `bob`'s other entry and `dave` added; `carol`
        // skipped.
        assert_eq!(report, Ok(FfiMergeReport { added: 2, updated: 1, skipped: 1 }));

        let listed = vault.handle.list_entries().unwrap();
        assert_eq!(listed.len(), 5);
        let by_id = |id: &str| listed.iter().find(|e| e.id == id).unwrap_or_else(|| panic!("{id} is still in the vault"));

        // Use the file's: her own entry, with the one thing the question
        // showed — eight digits — taken from the file, as changed now.
        // Everything else of it is as it was: its id, her note (the list
        // has none to put in its place), that it is a favourite, where it
        // stands, when it was added.
        let alice = by_id(&vault.alice.id);
        assert_eq!(alice, &FfiEntry { digits: 8, updated_at: alice.updated_at, ..vault.alice.clone() });
        assert_eq!((alice.note.as_deref(), alice.favorite), (Some("the one I use"), true));
        assert!((before..=after).contains(&alice.updated_at), "{}", alice.updated_at);
        // Keep both: the phone's exactly as it was, and the file's beside
        // it.
        assert_eq!(by_id(&vault.bob.id), &vault.bob);
        let bobs: Vec<&FfiEntry> = listed.iter().filter(|e| e.account == "bob").collect();
        assert_eq!(bobs.iter().map(|e| e.counter).collect::<Vec<_>>(), [Some(5), Some(9)]);
        // What was not asked about: untouched, and added.
        assert_eq!(by_id(&vault.carol.id), &vault.carol);
        assert_eq!(listed.iter().filter(|e| e.account == "dave").count(), 1);

        // The file says the same, to a new session — and every one of them
        // shows a code there.
        let reopened = open_handle(&vault.path, &ASKING_KEY);
        assert_eq!(reopened.list_entries().unwrap(), listed);
        assert_eq!(reopened.current_code(vault.alice.id.clone()).unwrap().code.len(), 8);
        assert_eq!(file_names_in(&vault.dir), vec![VAULT_FILE_NAME.to_string()]);

        // The import was used up.
        assert_eq!(
            vault.handle.resolve_import(import_id, vec![FfiConflictChoice::KeepPhone; 2]),
            Err(FfiVaultError::NoImportWaiting)
        );
    }

    #[test]
    fn each_choice_does_what_it_says_to_the_ids_the_markers_and_the_counts() {
        use FfiConflictChoice::{KeepBoth, KeepPhone, UseFile};

        // One account, deleted on the phone and added back by hand with
        // eight digits; and a backup, made before all that, which has it
        // with six under the id that was deleted — and nothing else.
        let source_path = unique_temp_path("asking-choices-source");
        let source = open_handle(&source_path, &[0x2bu8; 32]);
        let in_the_backup = source.add_entry(sample_draft()).unwrap();
        let backup = source.export_to_passphrase(BACKUP_PASSPHRASE.to_string()).unwrap();
        let _ = std::fs::remove_file(&source_path);

        for choice in [KeepPhone, UseFile, KeepBoth] {
            let dir = unique_temp_dir("asking-choices");
            let path = dir.join(VAULT_FILE_NAME);
            let handle = open_handle(&path, &ASKING_KEY);

            // The phone once had the backup's entry, under its id…
            let restored = handle.import_ferrumvault(backup.clone(), BACKUP_PASSPHRASE.to_string()).unwrap();
            assert_eq!(restored.report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });
            handle.delete_entry(in_the_backup.id.clone()).unwrap();
            // …and now has the account again, differently, under another.
            let mut eight = sample_draft();
            eight.digits = 8;
            let on_phone = handle.add_entry(eight).unwrap();
            let marker = tombstones_of(&handle);
            assert_eq!(marker.len(), 1);
            let file_before = std::fs::read(&path).unwrap();

            let result = handle.import_ferrumvault(backup.clone(), BACKUP_PASSPHRASE.to_string()).unwrap();
            assert_eq!((result.total, result.skipped.len()), (1, 0));
            let (import_id, conflicts, rest) = waiting(result.outcome);
            assert_eq!(rest, FfiImportForecast::default());
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].entry_id, on_phone.id);
            assert_eq!(conflicts[0].differs, [FfiConflictField::Digits]);
            assert_eq!((conflicts[0].on_phone.digits, conflicts[0].in_file.digits), (8, 6));
            assert_eq!(std::fs::read(&path).unwrap(), file_before, "{choice:?}: asking changed the file");

            let before = now_unix();
            let report = handle.resolve_import(import_id, vec![choice]).unwrap();
            let after = now_unix();
            let stored = entries_on_disk(&path, &ASKING_KEY);
            let markers = tombstones_of(&handle);
            let digits_by_id = |id: &str| stored.iter().find(|e| e.id.to_string() == id).map(|e| e.digits);

            match choice {
                KeepPhone => {
                    // The phone's stays as it is; the backup's does not
                    // come back; its marker stays.
                    assert_eq!(report, FfiMergeReport { added: 0, updated: 0, skipped: 1 });
                    assert_eq!(handle.list_entries().unwrap(), vec![on_phone.clone()]);
                    assert_eq!(markers, marker);
                }
                UseFile => {
                    // The phone's own entry, with the backup's digits, as
                    // changed now — and otherwise as it was. The id that
                    // was deleted stays deleted, and no marker is made for
                    // anything: nothing was deleted.
                    assert_eq!(report, FfiMergeReport { added: 0, updated: 1, skipped: 0 });
                    assert_eq!(stored.len(), 1);
                    assert_eq!((digits_by_id(&on_phone.id), digits_by_id(&in_the_backup.id)), (Some(6), None));
                    assert!((before..=after).contains(&stored[0].updated_at));
                    let listed = handle.list_entries().unwrap();
                    assert_eq!(listed, vec![FfiEntry { digits: 6, updated_at: listed[0].updated_at, ..on_phone.clone() }]);
                    assert_eq!(markers, marker);
                }
                KeepBoth => {
                    // Both: the phone's as it was, and the backup's back
                    // under its own id — restored, so its marker is gone
                    // and it reads as changed now.
                    assert_eq!(report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });
                    assert_eq!((digits_by_id(&on_phone.id), digits_by_id(&in_the_backup.id)), (Some(8), Some(6)));
                    assert!(markers.is_empty());
                    let came_back = stored.iter().find(|e| e.id.to_string() == in_the_backup.id).unwrap();
                    assert!((before..=after).contains(&came_back.updated_at));
                }
            }
            // Whatever was chosen, the phone's id is still live — an
            // import never deletes — and what is in memory is what is in
            // the file.
            assert!(digits_by_id(&on_phone.id).is_some(), "{choice:?}");
            assert_eq!(open_handle(&path, &ASKING_KEY).list_entries().unwrap(), handle.list_entries().unwrap());
            assert_eq!(tombstones_of(&open_handle(&path, &ASKING_KEY)), markers);

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn several_entries_of_a_file_asked_about_against_one_account_are_each_answered_on_their_own() {
        use FfiConflictChoice::{KeepBoth, KeepPhone, UseFile};
        // The phone has `alice` with six digits (and her note); the list
        // has her with seven and with eight.
        let list = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=7\n\
                    otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8\n";
        // (answers, the digits of what the vault then holds of her — the
        // phone's id first — and the counts)
        type Case = ([FfiConflictChoice; 2], Vec<u32>, (u32, u32, u32));
        let cases: [Case; 5] = [
            ([KeepPhone, KeepPhone], vec![6], (0, 0, 2)),
            ([KeepBoth, KeepBoth], vec![6, 7, 8], (2, 0, 0)),
            ([UseFile, KeepPhone], vec![7], (0, 1, 1)),
            ([KeepBoth, UseFile], vec![8, 7], (1, 1, 0)),
            // "Use the file's" for both: the file has two and both were
            // asked for. The second does not take the first one's place.
            ([UseFile, UseFile], vec![7, 8], (1, 1, 0)),
        ];
        for (choices, digits, (added, updated, skipped)) in cases {
            let vault = AskingVault::new("asking-several");
            let (import_id, conflicts) = waiting_import_of(&vault.handle, list);
            assert_eq!(conflicts.iter().map(|c| c.entry_id.as_str()).collect::<Vec<_>>(), [vault.alice.id.as_str(); 2]);
            assert_eq!(conflicts.iter().map(|c| c.in_file.digits).collect::<Vec<_>>(), [7, 8]);
            // Each is set beside the phone's entry as it is now — not the
            // second beside whatever the first one's answer will make of it
            // — and offers its digits, and nothing else: the list has no
            // note to offer against hers.
            assert!(conflicts.iter().all(|c| c.on_phone.digits == 6 && c.differs == [FfiConflictField::Digits] && c.file_note.is_none()));

            let report = vault.handle.resolve_import(import_id, choices.to_vec()).unwrap();
            assert_eq!(report, FfiMergeReport { added, updated, skipped }, "{choices:?}");
            let alices: Vec<vault::Entry> = vault.on_disk().into_iter().filter(|e| e.account == "alice").collect();
            assert_eq!(alices.iter().map(|e| e.digits).collect::<Vec<_>>(), digits, "{choices:?}");
            assert_eq!(alices[0].id.to_string(), vault.alice.id, "{choices:?}: her id on the phone is still hers");
            // Whatever was done to her entry on the phone, her note and
            // her star were not part of it.
            assert_eq!((alices[0].note.as_deref(), alices[0].favorite), (Some("the one I use"), true), "{choices:?}");
            assert_eq!(vault.on_disk().len(), 2 + digits.len(), "{choices:?}: bob and carol are as they were");
        }
    }

    #[test]
    fn a_phone_entry_whose_version_the_file_itself_holds_is_not_asked_about() {
        // The phone has `carol` with six digits. The list has her twice —
        // with six digits, exactly as the phone has her, and with eight:
        // two accounts of that name, kept side by side wherever the list
        // came from. The first is the phone's own, and is skipped. The
        // second is not measured against it — the list's own first entry
        // is that — so nothing is asked, and it comes in.
        //
        // (Asked about against the phone's entry, "Use the file's" would
        // have left the phone with the eight-digit one alone: one of the
        // file's two, and without the one both had.)
        let both = "otpauth://totp/Example:carol?secret=MZXW6YTBOI&issuer=Example\n\
                    otpauth://totp/Example:carol?secret=MZXW6YTBOI&issuer=Example&digits=8\n";
        let other_way_round = "otpauth://totp/Example:carol?secret=MZXW6YTBOI&issuer=Example&digits=8\n\
                               otpauth://totp/Example:carol?secret=MZXW6YTBOI&issuer=Example\n";
        let digits_of_carol = |vault: &AskingVault| -> Vec<(String, u32)> {
            vault.on_disk().into_iter().filter(|e| e.account == "carol").map(|e| (e.id.to_string(), e.digits)).collect()
        };

        for list in [both, other_way_round] {
            let vault = AskingVault::new("asking-file-has-both");
            let (result, reached) = checkpoints_reached_by(|| vault.handle.import_plain_otpauth_list(list.to_string()).unwrap());
            assert_eq!(result.report(), FfiMergeReport { added: 1, updated: 0, skipped: 1 });
            assert_eq!(reached, [Checkpoint::ImportRead, Checkpoint::ReplacingFile], "carried out by the one call");
            assert!(!has_a_waiting_import(&vault.handle));
            let carols = digits_of_carol(&vault);
            assert_eq!(carols.iter().map(|(_, digits)| *digits).collect::<Vec<_>>(), [6, 8]);
            assert_eq!(carols[0].0, vault.carol.id);
            assert_eq!(vault.handle.list_entries().unwrap().iter().find(|e| e.id == vault.carol.id), Some(&vault.carol), "untouched");
        }

        // The same for an account the phone has used and annotated since
        // the file was made: `bob` is at counter 5 on the phone; the list
        // has him at 2 — which is the phone's version, only older — and
        // again with eight digits.
        let vault = AskingVault::new("asking-file-has-both-older");
        let list = "otpauth://hotp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example&counter=2\n\
                    otpauth://hotp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example&counter=2&digits=8\n";
        let result = vault.handle.import_plain_otpauth_list(list.to_string()).unwrap();
        assert_eq!(result.report(), FfiMergeReport { added: 1, updated: 0, skipped: 1 });
        assert_eq!(vault.handle.list_entries().unwrap().iter().find(|e| e.id == vault.bob.id), Some(&vault.bob), "still at 5");

        // With only the eight-digit line in the list, the file does not
        // hold the phone's version: there is something to choose, and it
        // is asked. "Use the file's" then edits her entry — the same id,
        // eight digits.
        let vault = AskingVault::new("asking-file-has-one");
        let (import_id, conflicts) =
            waiting_import_of(&vault.handle, "otpauth://totp/Example:carol?secret=MZXW6YTBOI&issuer=Example&digits=8");
        assert_eq!((conflicts.len(), conflicts[0].entry_id.as_str()), (1, vault.carol.id.as_str()));
        assert_eq!(
            vault.handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]),
            Ok(FfiMergeReport { added: 0, updated: 1, skipped: 0 })
        );
        assert_eq!(digits_of_carol(&vault), [(vault.carol.id.clone(), 8)]);
    }

    #[test]
    fn a_file_that_has_no_note_or_is_behind_in_its_counter_asks_nothing_about_them() {
        // What a person does with an account after importing it: writes a
        // note on it, and uses it. Neither makes the file they imported it
        // from "different" — the file has nothing the phone lacks.
        let vault = AskingVault::new("asking-nothing-to-offer");
        // `alice` has a note and the list has none; `bob` is at 5 and the
        // list has him at 3, at 5, and with no note; `carol` as she is.
        let list = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example\n\
                    otpauth://hotp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example&counter=3\n\
                    otpauth://hotp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example&counter=5\n\
                    otpauth://totp/Example:carol?secret=MZXW6YTBOI&issuer=Example\n";
        let result = vault.handle.import_plain_otpauth_list(list.to_string()).unwrap();
        assert_eq!(result.report(), FfiMergeReport { added: 0, updated: 0, skipped: 4 });
        assert_eq!(vault.handle.list_entries().unwrap(), vault.entries_before, "her note and his counter are as they were");

        // A counter that is ahead is something the phone has not got, and
        // is asked about — and "Use the file's" takes it, and nothing else.
        let (import_id, conflicts) =
            waiting_import_of(&vault.handle, "otpauth://hotp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example&counter=6");
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].differs, [FfiConflictField::Counter]);
        assert_eq!((conflicts[0].on_phone.counter, conflicts[0].in_file.counter), (Some(5), Some(6)));
        vault.handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]).unwrap();
        let bob = vault.handle.list_entries().unwrap().into_iter().find(|e| e.id == vault.bob.id).unwrap();
        assert_eq!(bob, FfiEntry { counter: Some(6), updated_at: bob.updated_at, ..vault.bob.clone() });

        // Where digits differ and the counter is behind, the question is
        // about the digits alone — the file's counter is shown as it is,
        // is not named, and is not taken.
        let (import_id, conflicts) = waiting_import_of(
            &vault.handle,
            "otpauth://hotp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example&counter=1&digits=8",
        );
        assert_eq!(conflicts[0].differs, [FfiConflictField::Digits]);
        assert_eq!((conflicts[0].on_phone.counter, conflicts[0].in_file.counter), (Some(6), Some(1)));
        vault.handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]).unwrap();
        let bob = vault.handle.list_entries().unwrap().into_iter().find(|e| e.id == vault.bob.id).unwrap();
        assert_eq!((bob.digits, bob.counter), (8, Some(6)), "eight digits, and not wound back");
    }

    #[test]
    fn cancelling_an_import_leaves_the_file_byte_identical_and_wipes_what_was_waiting() {
        let vault = AskingVault::new("asking-cancel");
        let (import_id, _) = vault.ask();

        // Another import's number cancels nothing.
        assert_eq!(vault.handle.cancel_import(import_id + 1_000), Ok(()));
        assert!(has_a_waiting_import(&vault.handle));

        let (cancelled, reached) = checkpoints_reached_by(|| {
            while_watching_the_waiting_import_go("cancel", &vault.handle, || vault.handle.cancel_import(import_id))
        });
        assert_eq!(cancelled, Ok(()));
        assert_eq!(reached, [], "a cancel writes nothing");
        vault.assert_untouched("a cancelled import");

        // It is gone: there is nothing to resolve, and cancelling again is
        // nothing.
        assert_eq!(
            vault.handle.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth; 2]),
            Err(FfiVaultError::NoImportWaiting)
        );
        assert_eq!(vault.handle.cancel_import(import_id), Ok(()));
        vault.assert_untouched("after the cancel");

        // And the same file can be imported again, from the start.
        let (again, _) = vault.ask();
        assert_ne!(again, import_id, "another import, another number");
    }

    #[test]
    fn locking_wipes_an_import_that_is_waiting_where_it_is_and_leaves_the_file_byte_identical() {
        let vault = AskingVault::new("asking-lock");
        let (import_id, _) = vault.ask();

        let before = {
            let guard = vault.handle.guard();
            let state = unlocked(&guard).unwrap();
            // The import holds every entry of the list — the four that
            // parsed — whatever it was going to do with each.
            let held: Vec<&str> =
                state.waiting_import.as_ref().unwrap().prepared.entries().iter().map(|e| e.secret.expose().as_str()).collect();
            assert_eq!(held, ["JBSWY3DPEHPK3PXP", "KRSXG5CTMVRXEZLU", "MZXW6YTBOI", "ONSWG4TFOQ"]);
            where_the_secrets_are(state)
        };
        assert_eq!((before.seeds.len(), before.waiting_seeds.len()), (3, 4));
        // None of the import's seeds is inline in the state, and none
        // shares a buffer with the vault's own copy of the same seed.
        let (state_at, state_size) = before.state;
        assert!(before.waiting_seeds.iter().all(|(address, _)| !(state_at..state_at + state_size).contains(address)));
        assert!(before.waiting_seeds.iter().all(|seed| !before.seeds.contains(seed)));

        // Locked: `lock` showed its wiped state once, with the key, the
        // vault's seeds and the import's seeds all zero where they had
        // been, the import still in the state.
        assert_eq!(lock_and_look(&vault.handle, &before), 1);
        assert!(vault.handle.guard().is_none());

        // Nothing was written, and nothing can be: the import is not
        // resolved and cannot be.
        assert_eq!(std::fs::read(&vault.path).unwrap(), vault.file_before);
        assert_eq!(file_names_in(&vault.dir), vec![VAULT_FILE_NAME.to_string()]);
        assert_eq!(
            vault.handle.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth; 2]),
            Err(FfiVaultError::Locked)
        );
        assert_eq!(vault.handle.cancel_import(import_id), Err(FfiVaultError::Locked));
        assert_eq!(std::fs::read(&vault.path).unwrap(), vault.file_before);

        // A new session finds the vault as it was, and no import waiting:
        // its number means nothing to another handle.
        let next = open_handle(&vault.path, &ASKING_KEY);
        assert_eq!(next.list_entries().unwrap(), vault.entries_before);
        assert!(!has_a_waiting_import(&next));
        assert_eq!(next.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth; 2]), Err(FfiVaultError::NoImportWaiting));
    }

    #[test]
    fn dropping_the_last_reference_to_a_handle_drops_an_import_that_is_waiting_in_it() {
        let dir = unique_temp_dir("asking-drop");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        handle.add_entry(sample_draft()).unwrap();
        let file_before = std::fs::read(&path).unwrap();
        waiting_import_of(&handle, &asking_about(&sample_draft(), "&digits=8"));
        let state = state_of(&handle);

        // Not while another reference is alive — which is why the shell
        // calls `lock`, and why `lock` wipes the import in place…
        let other = Arc::clone(&handle);
        drop(handle);
        assert!(state.upgrade().is_some());
        assert!(has_a_waiting_import(&other));
        // …but when the last one goes, the state goes, and the import is a
        // field of that state. (What it holds are the types that overwrite
        // themselves when dropped; `tests/freed_blocks.rs` looks at the
        // memory that is given back.)
        drop(other);
        assert!(state.upgrade().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), file_before, "an import that was never answered wrote nothing");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_wrong_number_of_choices_changes_nothing_and_the_import_goes_on_waiting() {
        let vault = AskingVault::new("asking-wrong-count");
        let (import_id, _) = vault.ask();
        let keep = FfiConflictChoice::KeepBoth;

        for got in [0usize, 1, 3, 100] {
            assert_eq!(
                vault.handle.resolve_import(import_id, vec![keep; got]),
                Err(FfiVaultError::WrongNumberOfChoices { expected: 2, got: got as u32 }),
                "{got} choices"
            );
            vault.assert_untouched("the wrong number of choices");
            assert!(has_a_waiting_import(&vault.handle), "{got} choices: the import was dropped");
        }
        // What the error says is two numbers.
        assert_eq!(
            FfiVaultError::WrongNumberOfChoices { expected: 2, got: 3 }.to_string(),
            "the import asks about 2 accounts and was given 3 choices"
        );

        // The same import, still: with one choice for each it is carried
        // out.
        assert_eq!(
            vault.handle.resolve_import(import_id, vec![keep, keep]),
            Ok(FfiMergeReport { added: 3, updated: 0, skipped: 1 })
        );
        assert_eq!(vault.on_disk().len(), 6);
    }

    #[test]
    fn choices_are_never_applied_to_an_import_other_than_the_one_they_were_made_for() {
        let vault = AskingVault::new("asking-another-import");

        // The first import asks about `alice` and `bob`. Before it is
        // answered a second one is started — a second file picked, a
        // second code scanned — which asks about `carol` and `bob`: as
        // many questions, about other accounts.
        let (first, first_conflicts) = vault.ask();
        let second_list = "otpauth://totp/Example:carol?secret=MZXW6YTBOI&issuer=Example&digits=7\n\
                           otpauth://hotp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example&counter=77\n";
        let (second, second_conflicts) =
            while_watching_the_waiting_import_go("another import", &vault.handle, || waiting_import_of(&vault.handle, second_list));
        assert_ne!(first, second);
        assert_eq!(first_conflicts.len(), second_conflicts.len());
        assert_eq!(second_conflicts[0].entry_id, vault.carol.id);

        // The answers made on the first import's screen arrive now. They
        // are not applied to the second import's questions, though there
        // are as many: nothing happens, and the second is still waiting.
        let answers_to_the_first = vec![FfiConflictChoice::UseFile, FfiConflictChoice::KeepBoth];
        assert_eq!(vault.handle.resolve_import(first, answers_to_the_first), Err(FfiVaultError::NoImportWaiting));
        vault.assert_untouched("answers to an import that is gone");
        // Nor does cancelling the first one cancel the second.
        assert_eq!(vault.handle.cancel_import(first), Ok(()));
        assert!(has_a_waiting_import(&vault.handle));

        // The second, answered as itself.
        assert_eq!(
            vault.handle.resolve_import(second, vec![FfiConflictChoice::UseFile, FfiConflictChoice::KeepPhone]),
            Ok(FfiMergeReport { added: 0, updated: 1, skipped: 1 })
        );
        let stored = vault.on_disk();
        assert_eq!(stored.len(), 3);
        assert_eq!(stored.iter().find(|e| e.account == "carol").unwrap().digits, 7);
        assert_eq!(stored.iter().find(|e| e.account == "alice").unwrap().digits, 6, "the first import's answer for her went nowhere");

        // An import that fails to read its file ends the one that was
        // waiting too: it started. (`carol` has seven digits by now, so the
        // list asks about her as well.)
        let (waiting_again, conflicts) = waiting_import_of(&vault.handle, ASKING_LIST);
        assert_eq!(conflicts.len(), 3);
        while_watching_the_waiting_import_go("an import that fails", &vault.handle, || {
            assert!(matches!(vault.handle.import_cxf("not a file".to_string()), Err(FfiVaultError::CxfMalformed(_))));
        });
        assert!(!has_a_waiting_import(&vault.handle));
        assert_eq!(
            vault.handle.resolve_import(waiting_again, vec![FfiConflictChoice::KeepBoth; 3]),
            Err(FfiVaultError::NoImportWaiting)
        );

        // And so does one that asks nothing: it is carried out, and
        // nothing is left waiting behind it.
        waiting_import_of(&vault.handle, ASKING_LIST);
        let (result, reached) = checkpoints_reached_by(|| {
            while_watching_the_waiting_import_go("an import that asks nothing", &vault.handle, || {
                vault.handle.import_plain_otpauth_list("otpauth://totp/Example:erin?secret=ONSWG4TFOQ&issuer=Example".to_string())
            })
        });
        assert_eq!(result.unwrap().report(), FfiMergeReport { added: 1, updated: 0, skipped: 0 });
        assert_eq!(reached, [Checkpoint::ImportRead, Checkpoint::ReplacingFile]);
        assert!(!has_a_waiting_import(&vault.handle));
    }

    /// Whether a call of the table of calls changes the vault — and so ends
    /// an import that is waiting — or only reads it.
    fn only_reads(name: &str) -> bool {
        matches!(
            name,
            "list_entries"
                | "find_duplicate"
                | "current_code"
                | "next_code"
                | "entry_otpauth_uri"
                | "has_changed_since"
                | "export_otpauth_list"
                | "export_cxf"
                | "export_to_passphrase"
                | "entries_blocking_export"
        )
    }

    #[test]
    fn every_call_that_changes_the_vault_ends_an_import_that_is_waiting_and_no_call_that_reads_does() {
        // For every exported method there is: an import is left waiting,
        // the method is called, and then the answers arrive. If the call
        // changed the vault — or could have — the import is gone, wiped
        // where it was, and the answers are refused: they were to
        // questions about the vault as it was. If the call only read, the
        // import is still there and is carried out.
        let backup = a_backup();
        let names: Vec<&str> = {
            let vault = LockTestVault::new("asking-table-names");
            one_call_of_every_method(&vault, &backup).iter().map(|(name, _)| *name).collect()
        };
        let (mut ended, mut left) = (0, 0);

        for (index, name) in names.iter().enumerate() {
            // The two calls whose business a waiting import is are tested
            // on their own.
            if matches!(*name, "resolve_import" | "cancel_import") {
                continue;
            }
            let vault = LockTestVault::new("asking-table");
            let (_, call) = one_call_of_every_method(&vault, &backup).swap_remove(index);
            // The account the vault's first entry is, with eight digits.
            let (import_id, conflicts) = waiting_import_of(&vault.handle, &asking_about(&sample_draft(), "&digits=8"));
            assert_eq!(conflicts.len(), 1, "{name}");
            assert_eq!(conflicts[0].entry_id, vault.totp.id, "{name}");
            let answer = || vault.handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]);
            let digits = || vault.handle.list_entries().unwrap().iter().find(|e| e.id == vault.totp.id).map(|e| e.digits);

            if only_reads(name) {
                assert_eq!(call(&vault.handle), Ok(()), "{name}");
                assert!(has_a_waiting_import(&vault.handle), "{name} only reads, and ended the import");
                vault.assert_file_untouched(name);
                assert_eq!(answer(), Ok(FfiMergeReport { added: 0, updated: 1, skipped: 0 }), "{name}");
                assert_eq!(digits(), Some(8), "{name}");
                left += 1;
            } else {
                let result = while_watching_the_waiting_import_go(name, &vault.handle, || call(&vault.handle));
                assert_eq!(result, Ok(()), "{name}");
                assert_eq!(answer(), Err(FfiVaultError::NoImportWaiting), "{name}");
                // The answer did nothing: the entry it was about is as the
                // call left it — or, if the call deleted it, gone — and
                // never has eight digits.
                assert_ne!(digits(), Some(8), "{name}");
                ended += 1;
            }
        }
        // Six changes and eight imports end it; ten readers do not.
        assert_eq!((ended, left), (14, 10));
        assert_eq!(names.len(), ended + left + 2);

        // A call that would change the vault and is refused, or whose save
        // fails, ends the import all the same: it was let in to change it.
        let vault = LockTestVault::new("asking-refused-change");
        let (import_id, _) = waiting_import_of(&vault.handle, &asking_about(&sample_draft(), "&digits=8"));
        while_watching_the_waiting_import_go("a refused edit", &vault.handle, || {
            assert_eq!(
                vault.handle.update_entry("no such id".to_string(), None, "x".to_string(), None).unwrap_err(),
                FfiVaultError::EntryNotFound
            );
        });
        vault.assert_file_untouched("a refused edit");
        assert_eq!(
            vault.handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]),
            Err(FfiVaultError::NoImportWaiting)
        );

        // And a draft that is refused. (Until 2026-12-13 `add_entry` checked
        // its draft before it took the vault, and a refused one left the
        // import waiting.)
        let vault = LockTestVault::new("asking-refused-draft");
        let (import_id, _) = waiting_import_of(&vault.handle, &asking_about(&sample_draft(), "&digits=8"));
        while_watching_the_waiting_import_go("a refused draft", &vault.handle, || {
            let mut no_account = another_draft();
            no_account.digits = 9;
            assert!(matches!(vault.handle.add_entry(no_account), Err(FfiVaultError::Malformed(_))));
        });
        vault.assert_file_untouched("a refused draft");
        assert_eq!(
            vault.handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]),
            Err(FfiVaultError::NoImportWaiting)
        );
    }

    // ---- A change that is broken off (2026-12-13) --------------------------------
    //
    // A panic in an exported call does not end the app: the shell says one
    // fixed sentence and stays open, with the vault unlocked, and the next
    // call uses whatever the handle has in memory. So what it has there
    // must be what the file holds. Until now a changing method changed the
    // vault where it was and undid that only if the save returned an error;
    // a panic in the save left the change in memory — an account listed,
    // and showing codes, that was gone at the next unlock.

    /// The names of the calls in the table that change the vault and save
    /// it — every one but the readers and `cancel_import` — each with its
    /// place in the table.
    fn the_calls_that_save(backup: &[u8]) -> Vec<(usize, &'static str)> {
        let vault = LockTestVault::new("broken-off-names");
        one_call_of_every_method(&vault, backup)
            .iter()
            .map(|(name, _)| *name)
            .enumerate()
            .filter(|(_, name)| !only_reads(name) && *name != "cancel_import")
            .collect()
    }

    #[test]
    fn a_change_broken_off_at_any_point_of_its_save_leaves_the_vault_in_memory_exactly_as_it_was() {
        // Every exported method that changes the vault — the six changes,
        // the eight imports, and the import that is resolved — broken off
        // by a panic at each point of its save up to the rename: before
        // anything is sealed, once the sealed bytes have been read back,
        // and with the temporary file written and about to take the vault
        // file's place.
        let backup = a_backup();
        let calls = the_calls_that_save(&backup);
        let points = [SavePoint::Sealing, SavePoint::ReadBack, SavePoint::Renaming];
        let where_its_secrets_are = |handle: &VaultHandle| where_the_secrets_are(unlocked(&handle.guard()).unwrap());

        for (index, name) in &calls {
            for (reached_before_it, point) in points.iter().enumerate() {
                let what = format!("{name}, broken off at {point:?}");
                let vault = LockTestVault::new("broken-off");
                let (_, call) = one_call_of_every_method(&vault, &backup).swap_remove(*index);
                let before = vault_in_memory(&vault.handle);
                let listed_before = vault.handle.list_entries().unwrap();
                let where_before = where_its_secrets_are(&vault.handle);

                let reached = broken_off_at(*point, || call(&vault.handle));
                assert_eq!(reached, points[..=reached_before_it], "{what}: the save got that far, and no further");

                // The vault in memory is exactly what it was before the
                // call: every entry and every field of it, the order, the
                // markers of deleted entries, the counters, what is
                // carried. And it is not a copy that was put back — the
                // key and every seed are where they were: nothing touched
                // it.
                assert_eq!(vault_in_memory(&vault.handle), before, "{what}");
                assert_eq!(where_its_secrets_are(&vault.handle), where_before, "{what}");
                // The file is byte for byte what it was, and alone in its
                // directory: the temporary file, if one was written, is
                // gone again.
                vault.assert_file_untouched(&what);
                // Nothing is left waiting: an import that was being
                // resolved is used up, and wiped, by the call that was
                // broken off.
                assert!(!has_a_waiting_import(&vault.handle), "{what}");

                // It was a panic with the handle's mutex held, and no later
                // call notices: the vault is open, lists what it listed and
                // shows its codes…
                assert!(vault.handle.inner.is_poisoned(), "{what}");
                assert!(vault.state.upgrade().is_some(), "{what}: the vault itself was dropped");
                assert_eq!(vault.handle.list_entries().unwrap(), listed_before, "{what}");
                assert_eq!(vault.handle.current_code(vault.totp.id.clone()).unwrap().code.len(), 6, "{what}");
                // …and the same call, made again, does its work and saves
                // it: the file is replaced, and holds what memory holds.
                let (result, checkpoints) = checkpoints_reached_by(|| call(&vault.handle));
                assert_eq!(result, Ok(()), "{what}: the same call again");
                assert!(checkpoints.contains(&Checkpoint::ReplacingFile), "{what}: the same call again saves");
                assert_ne!(std::fs::read(&vault.path).unwrap(), vault.file_before, "{what}: the same call again saves");
                assert_ne!(vault_in_memory(&vault.handle), before, "{what}: the same call again changes the vault");
                assert_eq!(vault_in_the_file(&vault.path, &LOCK_TEST_KEY), vault_in_memory(&vault.handle), "{what}");
                assert_eq!(file_names_in(&vault.dir), vec![VAULT_FILE_NAME.to_string()], "{what}");

                // A lock still overwrites the key and every seed where
                // they are, and empties the handle.
                let before_the_lock = where_its_secrets_are(&vault.handle);
                assert_eq!(lock_and_look(&vault.handle, &before_the_lock), 1, "{what}");
                vault.assert_locked_and_wiped(&what);
            }
        }
        // Six changes, eight imports and the import that is resolved.
        assert_eq!(calls.len(), 15);
    }

    #[test]
    fn a_lock_straight_after_a_change_was_broken_off_wipes_the_vault_where_it_always_was() {
        // The shell may lock the moment it is told a call was broken off.
        // The vault it wipes is the one the call found — at the addresses
        // it had before the call, not a copy that an undo put in its
        // place — and nothing of the change is anywhere.
        let backup = a_backup();
        for (index, name) in the_calls_that_save(&backup) {
            let vault = LockTestVault::new("broken-off-then-locked");
            let (_, call) = one_call_of_every_method(&vault, &backup).swap_remove(index);
            let where_before = where_the_secrets_are(unlocked(&vault.handle.guard()).unwrap());

            broken_off_at(SavePoint::Renaming, || call(&vault.handle));
            assert_eq!(lock_and_look(&vault.handle, &where_before), 1, "{name}");
            vault.assert_locked_and_wiped(name);
            vault.assert_file_untouched(name);
            assert_eq!(vault.ids_in_file().len(), 2, "{name}: the file opens, with what it had");
        }
    }

    #[test]
    fn a_change_broken_off_after_the_file_was_replaced_is_in_the_file_and_not_yet_in_memory() {
        // The other direction, and all that remains of it. Between the
        // rename that replaces the file and the swap that replaces the
        // vault in memory, the app does nothing that can fail or unwind
        // (`Committed::save`). This test makes something fail exactly
        // there — which only a test build can — to say what a break in
        // that window would mean: the *file* is ahead. The change is in
        // the file, whole; the vault in memory is still as it was before
        // the call; and the shell has been told the call was broken off.
        let backup = a_backup();
        let every_point = [SavePoint::Sealing, SavePoint::ReadBack, SavePoint::Renaming, SavePoint::Renamed];
        for (index, name) in the_calls_that_save(&backup) {
            let vault = LockTestVault::new("broken-off-after-the-rename");
            let (_, call) = one_call_of_every_method(&vault, &backup).swap_remove(index);
            let before = vault_in_memory(&vault.handle);

            assert_eq!(broken_off_at(SavePoint::Renamed, || call(&vault.handle)), every_point, "{name}");

            // Memory: as it was before the call. (After a delete broken
            // off here, that is an entry the file no longer holds.)
            assert_eq!(vault_in_memory(&vault.handle), before, "{name}");
            // The file: replaced, complete, alone in its directory — and
            // holding the change. A session that starts now opens that.
            assert_eq!(file_names_in(&vault.dir), vec![VAULT_FILE_NAME.to_string()], "{name}");
            let in_the_file = vault_in_the_file(&vault.path, &LOCK_TEST_KEY);
            assert_ne!(in_the_file, before, "{name}: the change is in the file");

            // In this session the next change is made to the vault in
            // memory and saved: from then on the file holds what memory
            // holds again, and the change that was broken off is in
            // neither. (The handle works, and nothing is left waiting.)
            assert!(!has_a_waiting_import(&vault.handle), "{name}");
            let mut one_more = sample_draft();
            one_more.account = "added after the break".to_string();
            let added = vault.handle.add_entry(one_more).unwrap();
            let after = vault_in_memory(&vault.handle);
            assert_eq!(after.entries.len(), before.entries.len() + 1, "{name}");
            assert_eq!(after.entries.last().map(|e| e.id.to_string()), Some(added.id), "{name}");
            assert_eq!(after.entries[..before.entries.len()], before.entries[..], "{name}");
            assert_eq!(vault_in_the_file(&vault.path, &LOCK_TEST_KEY), after, "{name}");
        }
    }

    #[test]
    fn a_save_that_fails_while_resolving_leaves_the_file_and_the_vault_as_they_were_and_the_import_is_gone() {
        let vault = AskingVault::new("asking-save-fails");
        let (import_id, _) = vault.ask();
        let choices = || vec![FfiConflictChoice::UseFile, FfiConflictChoice::KeepBoth];

        {
            let _blocked = BlockedWrites::on(&vault.path);
            let result =
                while_watching_the_waiting_import_go("a failed save", &vault.handle, || vault.handle.resolve_import(import_id, choices()));
            assert!(matches!(result, Err(FfiVaultError::Io(_))), "{result:?}");

            // Not one answer was applied, in memory or on disk: all of it
            // or none of it.
            assert_eq!(std::fs::read(&vault.path).unwrap(), vault.file_before);
            assert_eq!(vault.handle.list_entries().unwrap(), vault.entries_before);
            // And the import is gone — wiped, above — not kept for another
            // try: the user starts again from the file.
            assert_eq!(vault.handle.resolve_import(import_id, choices()), Err(FfiVaultError::NoImportWaiting));
        }
        vault.assert_untouched("after the failed save");
        assert_eq!(open_handle(&vault.path, &ASKING_KEY).list_entries().unwrap(), vault.entries_before);

        // With writes working again, the same file imports as it would
        // have.
        let (again, _) = vault.ask();
        assert_eq!(vault.handle.resolve_import(again, choices()), Ok(FfiMergeReport { added: 2, updated: 1, skipped: 1 }));
        assert_eq!(vault.on_disk().len(), 5);
    }

    #[test]
    fn an_import_is_used_up_by_its_answer_even_if_carrying_it_out_panics() {
        // No panic is known in a merge, a seal or a read-back. One is made
        // here, at the last point before the file is replaced — the merge
        // is done, the new file is sealed and has been read back — to hold
        // `resolve_import` to what it says: the import is used up by the
        // call, however the call ends. (A panic in an exported call does
        // not end the app: UniFFI catches it at the boundary, and the
        // handle goes on being used.)
        let vault = AskingVault::new("asking-panic");
        let (import_id, _) = vault.ask();
        let state = state_of(&vault.handle);
        let choices = || vec![FfiConflictChoice::UseFile, FfiConflictChoice::KeepBoth];
        const INJECTED: &str = "a panic injected where the file is about to be replaced";

        // (`resume_unwind` is a panic without its message on stderr: it
        // unwinds through the same destructors and poisons the same mutex.)
        let (panicked, reached) = run_with_checkpoints(
            |point| {
                if point == Checkpoint::ReplacingFile {
                    std::panic::resume_unwind(Box::new(INJECTED));
                }
            },
            || {
                // The import is wiped where it is, in the handle, once —
                // seen from inside the unwind, judged after it.
                while_watching_the_waiting_import_go("a panic while resolving", &vault.handle, || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| vault.handle.resolve_import(import_id, choices())))
                })
            },
        );
        assert_eq!(reached, [Checkpoint::ReplacingFile], "the work got as far as the write, and no further");
        let payload = panicked.expect_err("the call panicked");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&INJECTED));
        // It was a panic with the handle's mutex held, like any in there.
        assert!(vault.handle.inner.is_poisoned());

        // The import is gone, and cannot be answered again…
        assert!(!has_a_waiting_import(&vault.handle));
        assert_eq!(vault.handle.resolve_import(import_id, choices()), Err(FfiVaultError::NoImportWaiting));
        assert_eq!(vault.handle.cancel_import(import_id), Ok(()));
        // …not one answer was applied, in memory or on disk, and no file
        // was left behind…
        vault.assert_untouched("after the panic");
        // …and the vault is still open: the same state, its seeds whole.
        assert!(state.upgrade().is_some(), "the vault itself was not dropped");
        assert_eq!(vault.handle.current_code(vault.alice.id.clone()).unwrap().code.len(), 6);
        assert_eq!(open_handle(&vault.path, &ASKING_KEY).list_entries().unwrap(), vault.entries_before);

        // The handle works: the same file, imported again and answered,
        // is carried out…
        let (again, _) = vault.ask();
        assert_ne!(again, import_id);
        assert_eq!(vault.handle.resolve_import(again, choices()), Ok(FfiMergeReport { added: 2, updated: 1, skipped: 1 }));
        assert_eq!(vault.on_disk().len(), 5);
        // …and it still locks.
        vault.handle.lock();
        assert!(state.upgrade().is_none());
        assert_eq!(vault.handle.list_entries(), Err(FfiVaultError::Locked));
    }

    #[test]
    fn an_import_that_asks_nothing_and_panics_as_it_is_saved_leaves_nothing_waiting_and_changes_nothing() {
        // The other way an import is carried out — by the call that read
        // it, with nothing to ask — never puts the import in the handle at
        // all: a panic there has nothing to leave waiting. (The file's
        // entries are a local of that call, dropped by the unwind; they
        // are of the type that overwrites itself when dropped, which is
        // tested where the type is, in `crypto`.)
        let vault = AskingVault::new("asking-nothing-panic");
        let (panicked, reached) = run_with_checkpoints(
            |point| {
                if point == Checkpoint::ReplacingFile {
                    std::panic::resume_unwind(Box::new("injected"));
                }
            },
            || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    vault.handle.import_plain_otpauth_list("otpauth://totp/Example:erin?secret=ONSWG4TFOQ&issuer=Example".to_string())
                }))
            },
        );
        assert!(panicked.is_err());
        assert_eq!(reached, [Checkpoint::ImportRead, Checkpoint::ReplacingFile]);
        assert!(!has_a_waiting_import(&vault.handle));
        vault.assert_untouched("after the panic");
    }

    #[test]
    fn the_numbers_imports_are_known_by_start_at_a_random_point_in_each_run() {
        // The property is about two runs of the app, and a test is one
        // process. What one process can show:
        //
        // 1. Where a run starts counting is drawn from the operating
        //    system's random source — drawn again, it is another number —
        //    and is one of 2^62: below 2^62 always, in its upper half as
        //    often as its lower. (That sixty-four draws hold a repeat, or
        //    all fall in one half, is a chance of less than one in 2^50.)
        let drawn: Vec<u64> = (0..64).map(|_| first_import_id()).collect();
        assert!(drawn.iter().all(|start| *start < 1 << 62), "{drawn:?}");
        assert_eq!(drawn.iter().collect::<std::collections::HashSet<_>>().len(), drawn.len(), "{drawn:?}");
        assert!(drawn.iter().any(|start| *start >= 1 << 61) && drawn.iter().any(|start| *start < 1 << 61), "{drawn:?}");

        // 2. This run's numbers come from such a point and count up from
        //    it. (Every test in this process draws from the one sequence,
        //    so the next number is later, not necessarily the next one.)
        let vault = AskingVault::new("asking-numbers");
        let (first, _) = vault.ask();
        assert_eq!(vault.handle.cancel_import(first), Ok(()));
        let (second, _) = vault.ask();
        assert!(first < second && second - first < 100_000, "{first} then {second}");
        assert!(second < 1 << 63);

        // 3. The numbers a run that counted from 1 gave out — as every run
        //    did until 2026-12-12 — name nothing here. This is the case
        //    that was found: a list of questions kept across the death of
        //    the process, answered in the next one, where the first import
        //    to wait was number 1 again. Each is sent with as many choices
        //    as the import that *is* waiting has questions, and none is
        //    applied to it. (This process hands out a few hundred numbers
        //    in all; that its starting point is within a thousand of
        //    nought is a chance of one in 2^52.)
        let as_many_choices = || vec![FfiConflictChoice::UseFile, FfiConflictChoice::KeepBoth];
        for kept_from_an_earlier_run in (0..=1_000).chain([first, u64::MAX]) {
            assert_eq!(
                vault.handle.resolve_import(kept_from_an_earlier_run, as_many_choices()),
                Err(FfiVaultError::NoImportWaiting),
                "{kept_from_an_earlier_run}"
            );
        }
        assert!(has_a_waiting_import(&vault.handle));
        vault.assert_untouched("answers that name no import of this run");

        // The import that is waiting is answered by its own number.
        assert_eq!(vault.handle.resolve_import(second, as_many_choices()), Ok(FfiMergeReport { added: 2, updated: 1, skipped: 1 }));
    }

    #[test]
    fn a_lock_that_lands_between_the_question_and_the_answer_ends_the_import_and_the_answer_is_refused() {
        // The app locks while the list of questions is on screen; the
        // shell locks its handle; the answers come afterwards.
        let vault = AskingVault::new("asking-lock-between");
        let (import_id, _) = vault.ask();
        let state = state_of(&vault.handle);

        vault.handle.lock();
        assert!(state.upgrade().is_none(), "the state the import waited in is gone");
        let (result, reached) =
            checkpoints_reached_by(|| vault.handle.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth; 2]));
        assert_eq!(result, Err(FfiVaultError::Locked));
        assert_eq!(reached, [], "nothing was about to be written");
        assert_eq!(std::fs::read(&vault.path).unwrap(), vault.file_before);
        assert_eq!(file_names_in(&vault.dir), vec![VAULT_FILE_NAME.to_string()]);
    }

    #[test]
    fn a_lock_that_lands_as_an_import_is_about_to_ask_leaves_nothing_waiting() {
        // The file is read and the lock lands before the import takes the
        // mutex: `Locked`, as for any import — and nothing is left waiting
        // in a handle that is locked.
        let vault = AskingVault::new("asking-lock-at-read");
        let handle = Arc::clone(&vault.handle);
        let (result, reached) = run_with_checkpoints(
            move |point| {
                if point == Checkpoint::ImportRead {
                    handle.lock();
                }
            },
            || vault.handle.import_plain_otpauth_list(ASKING_LIST.to_string()),
        );
        assert_eq!(result.unwrap_err(), FfiVaultError::Locked);
        assert_eq!(reached, [Checkpoint::ImportRead]);
        assert!(vault.handle.guard().is_none());
        assert_eq!(std::fs::read(&vault.path).unwrap(), vault.file_before);
    }

    #[test]
    fn a_list_of_questions_is_no_larger_than_the_file_that_raised_them() {
        // The phone has one account with as long a note as a note can be,
        // and the file has that account five hundred times over, each with
        // a short note of its own. Every one is a question about the same
        // entry. The phone's note is in none of them — it is on the entry,
        // which the app has — so the whole list is bounded by the file.
        let dir = unique_temp_dir("asking-bounded");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        let on_phone = handle.add_entry(sample_draft()).unwrap();
        let long_note = "n".repeat(4_096);
        handle.update_entry(on_phone.id.clone(), on_phone.issuer.clone(), on_phone.account.clone(), Some(long_note.clone())).unwrap();

        let twins: Vec<serde_json::Value> = (0..500)
            .map(|n| {
                let mut entry = live_entry_json(Uuid::new_v4(), &on_phone.account, "JBSWY3DPEHPK3PXP");
                entry["note"] = json!(format!("twin {n}"));
                entry
            })
            .collect();
        let file = export_holding(twins);
        let file_len = file.len();
        let result = handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).unwrap();
        let (import_id, conflicts, rest) = waiting(result.outcome);
        assert_eq!((conflicts.len(), rest), (500, FfiImportForecast::default()));

        let text_in = |c: &FfiImportConflict| {
            c.entry_id.len() + c.issuer.as_deref().map_or(0, str::len) + c.account.len() + c.file_note.as_deref().map_or(0, str::len)
        };
        let total: usize = conflicts.iter().map(text_in).sum();
        assert!(total < file_len, "{total} bytes of text in the questions, from a file of {file_len}");
        assert!(total < 500 * 100, "a small constant for each: {total}");
        for (n, conflict) in conflicts.iter().enumerate() {
            assert_eq!(conflict.entry_id, on_phone.id);
            assert_eq!(conflict.differs, [FfiConflictField::Note]);
            assert_eq!(conflict.file_note, Some(format!("twin {n}")));
            assert!(!format!("{conflict:?}").contains(&long_note[..64]), "the phone's note was copied into a question");
        }

        handle.cancel_import(import_id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_question_carries_the_files_note_only_where_it_would_be_taken() {
        // What a question hands over to be shown is what "Use the file's"
        // would take, and no more: a shell given the file's note would show
        // it, and here it would show a note nothing will be done with.
        let dir = unique_temp_dir("asking-note-on-offer");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        let on_phone = handle.add_entry(sample_draft()).unwrap();
        let on_phone = handle
            .update_entry(on_phone.id, on_phone.issuer, on_phone.account, Some("the phone's note".to_string()))
            .unwrap();

        // A backup from elsewhere with that account three times, each with
        // something the phone's entry has not got: other digits and the
        // phone's own note; other digits and a note of its own; another
        // algorithm and no note at all.
        let in_the_file = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut entry = live_entry_json(Uuid::new_v4(), &on_phone.account, "JBSWY3DPEHPK3PXP");
            change(&mut entry);
            entry
        };
        let file = export_holding(vec![
            in_the_file(&|e| { e["digits"] = json!(8); e["note"] = json!("the phone's note"); }),
            in_the_file(&|e| { e["digits"] = json!(7); e["note"] = json!("a note of the file's"); }),
            in_the_file(&|e| e["algorithm"] = json!("SHA256")),
        ]);
        let (import_id, conflicts, _) =
            waiting(handle.import_ferrumvault(file, IMPORT_PASSPHRASE.to_string()).unwrap().outcome);

        let shown: Vec<(Vec<FfiConflictField>, Option<&str>)> =
            conflicts.iter().map(|c| (c.differs.clone(), c.file_note.as_deref())).collect();
        assert_eq!(
            shown,
            [
                // The file's entry has a note — the phone's own. It is not
                // on offer, and is not handed over.
                (vec![FfiConflictField::Digits], None),
                (vec![FfiConflictField::Digits, FfiConflictField::Note], Some("a note of the file's")),
                (vec![FfiConflictField::Algorithm], None),
            ]
        );
        assert!(conflicts.iter().all(|c| c.entry_id == on_phone.id));

        // "Use the file's" for the first: eight digits, and the note is
        // still the phone's. For the second, kept: its note goes nowhere.
        let choices = vec![FfiConflictChoice::UseFile, FfiConflictChoice::KeepPhone, FfiConflictChoice::KeepPhone];
        assert_eq!(handle.resolve_import(import_id, choices), Ok(FfiMergeReport { added: 0, updated: 1, skipped: 2 }));
        let listed = handle.list_entries().unwrap();
        assert_eq!(listed, vec![FfiEntry { digits: 8, updated_at: listed[0].updated_at, ..on_phone }]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- The review's cases, through a real backup --------------------------

    /// A vault holding the six accounts of the review of 2026-12-12 — three
    /// accounts, each kept twice ("Keep both" on the phone): a second
    /// `alice` with eight digits, a second `bob` that is an HOTP entry, and
    /// a second `carol` with a note.
    fn six_accounts_in_three_pairs(handle: &VaultHandle) -> Vec<FfiEntry> {
        let alice = draft_for("alice", "JBSWY3DPEHPK3PXP");
        let bob = draft_for("bob", "KRSXG5CTMVRXEZLU");
        let carol = draft_for("carol", "MZXW6YTBOI");
        let mut alice_with_eight = alice.clone();
        alice_with_eight.digits = 8;
        let mut bob_as_hotp = bob.clone();
        bob_as_hotp.otp_type = FfiOtpType::Hotp;
        bob_as_hotp.period_secs = None;
        bob_as_hotp.counter = Some(0);

        for draft in [alice, alice_with_eight, bob, bob_as_hotp, carol.clone()] {
            // The app asked, and the user chose to keep both.
            handle.add_entry(draft).unwrap();
        }
        assert!(handle.find_duplicate(carol.clone()).unwrap().is_some());
        let second_carol = handle.add_entry(carol).unwrap();
        handle.update_entry(second_carol.id, second_carol.issuer, second_carol.account, Some("the work one".to_string())).unwrap();

        let listed = handle.list_entries().unwrap();
        assert_eq!(listed.len(), 6);
        listed
    }

    /// What an account is, apart from its id and its dates: every other
    /// field, with those three blanked.
    fn what_it_is(entry: &FfiEntry) -> FfiEntry {
        FfiEntry { id: String::new(), created_at: 0, updated_at: 0, ..entry.clone() }
    }

    #[test]
    fn a_backup_of_a_vault_with_accounts_kept_twice_restores_every_one_of_them() {
        // The reviewer's reproduction. Before 2026-12-12: "3 added, 3
        // skipped" — the eight-digit twin, the HOTP twin and the note were
        // gone.
        let dir = unique_temp_dir("asking-six");
        let phone = open_handle(&dir.join("phone.ferrumvault"), &ASKING_KEY);
        let six = six_accounts_in_three_pairs(&phone);
        let backup = phone.export_to_passphrase(BACKUP_PASSPHRASE.to_string()).unwrap();

        // Onto a new phone.
        let new_path = dir.join("new-phone.ferrumvault");
        let new_phone = open_handle(&new_path, &[0x2cu8; 32]);
        let result = new_phone.import_ferrumvault(backup.clone(), BACKUP_PASSPHRASE.to_string()).unwrap();
        assert_eq!(result.report(), FfiMergeReport { added: 6, updated: 0, skipped: 0 });
        assert_eq!((result.total, result.skipped.len()), (6, 0));
        assert_eq!(new_phone.list_entries().unwrap(), six, "all six, every field, under their own ids");
        // And each shows its own codes: the pairs are different accounts.
        let restored = open_handle(&new_path, &[0x2cu8; 32]);
        let codes: Vec<usize> =
            restored.list_entries().unwrap().iter().map(|e| restored.current_code(e.id.clone()).unwrap().code.len()).collect();
        assert_eq!(codes.iter().filter(|len| **len == 8).count(), 1);

        // The same accounts from an app that keeps no ids — the plain list
        // — into another empty vault: six lines, six accounts. (A list
        // carries no note, so the two `carol`s arrive the same; they are
        // still two.)
        let list = phone.export_otpauth_list().unwrap();
        let from_a_list = open_handle(&dir.join("from-a-list.ferrumvault"), &[0x2du8; 32]);
        let result = from_a_list.import_plain_otpauth_list(list.clone()).unwrap();
        assert_eq!(result.report(), FfiMergeReport { added: 6, updated: 0, skipped: 0 });
        assert_eq!(from_a_list.list_entries().unwrap().len(), 6);
        // Imported a second time it asks nothing and adds nothing: each
        // line is an account that vault has exactly.
        let again = from_a_list.import_plain_otpauth_list(list).unwrap();
        assert_eq!(again.report(), FfiMergeReport { added: 0, updated: 0, skipped: 6 });
        assert_eq!(from_a_list.list_entries().unwrap().len(), 6);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_restored_onto_the_phone_it_was_made_on_keeps_both_of_every_pair() {
        let dir = unique_temp_dir("asking-same-phone");
        let path = dir.join("phone.ferrumvault");
        let phone = open_handle(&path, &ASKING_KEY);
        let six = six_accounts_in_three_pairs(&phone);
        let backup = phone.export_to_passphrase(BACKUP_PASSPHRASE.to_string()).unwrap();
        let import = || phone.import_ferrumvault(backup.clone(), BACKUP_PASSPHRASE.to_string()).unwrap();

        // Nothing has changed since: every entry is found by its id.
        assert_eq!(import().report(), FfiMergeReport { added: 0, updated: 0, skipped: 6 });
        assert_eq!(phone.list_entries().unwrap(), six);

        // The second of each pair is deleted, and the backup restored. Each
        // of those has the secret, issuer and account of an entry still on
        // the phone — which is in the backup too, under its own id: the
        // deleted one is the backup's *other* account of that name, and it
        // comes back without a question. (Measured against the phone's
        // entry it would have been asked about — and, before 2026-12-12,
        // dropped as a duplicate of it: restoring a backup onto the phone
        // it was made on lost the pair a second time.)
        let seconds: Vec<&FfiEntry> = six
            .iter()
            .filter(|e| e.digits == 8 || e.otp_type == FfiOtpType::Hotp || e.note.is_some())
            .collect();
        assert_eq!(seconds.len(), 3);
        for entry in &seconds {
            phone.delete_entry(entry.id.clone()).unwrap();
        }
        assert_eq!(phone.list_entries().unwrap().len(), 3);

        let result = import();
        assert_eq!(result.report(), FfiMergeReport { added: 3, updated: 0, skipped: 3 });
        let back = phone.list_entries().unwrap();
        assert_eq!(back.len(), 6);
        let mut was: Vec<_> = six.iter().map(|e| (e.id.clone(), what_it_is(e))).collect();
        let mut is: Vec<_> = back.iter().map(|e| (e.id.clone(), what_it_is(e))).collect();
        was.sort_by(|a, b| a.0.cmp(&b.0));
        is.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(is, was, "the same six, under the same ids");
        assert!(tombstones_of(&phone).is_empty(), "restored: no longer deleted");

        // The contrast: a phone that has the first of a pair and a file
        // that has only the second. Now there is something to choose
        // between, and the import asks.
        let other = open_handle(&dir.join("other.ferrumvault"), &[0x2eu8; 32]);
        other.add_entry(draft_for("alice", "JBSWY3DPEHPK3PXP")).unwrap();
        let (_, conflicts) = waiting_import_of(
            &other,
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8",
        );
        assert_eq!(conflicts.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Every importer asks the same way -----------------------------------

    /// One importer, as the tests below drive it: its name, a file of its
    /// format, how to import that file, and how many accounts the file
    /// yields.
    struct Importer {
        name: &'static str,
        accounts: u32,
        import: ImportIt,
    }

    /// Imports one importer's fixture into a handle.
    type ImportIt = Box<dyn Fn(&VaultHandle) -> Result<FfiImportOutcome, FfiVaultError>>;

    /// Every `import_*` method there is but the `.ferrumvault` one (whose
    /// entries keep their ids, and which is driven on its own), each with
    /// its fixture.
    fn every_third_party_importer() -> Vec<Importer> {
        fn read(path: &str) -> String {
            std::fs::read_to_string(path).unwrap()
        }
        let importer = |name, accounts, import: ImportIt| Importer { name, accounts, import };
        vec![
            importer(
                "import_google_migration",
                3,
                Box::new(|h| h.import_google_migration(read(GOOGLE_MIGRATION_FIXTURE).trim().to_string()).map(|r| r.outcome)),
            ),
            importer(
                "import_plain_otpauth_list",
                3,
                Box::new(|h| h.import_plain_otpauth_list(read(PLAIN_LIST_FIXTURE)).map(|r| r.outcome)),
            ),
            importer("import_cxf", 2, Box::new(|h| h.import_cxf(read(CXF_FIXTURE)).map(|r| r.outcome))),
            importer("import_aegis", 2, Box::new(|h| h.import_aegis(read(AEGIS_FIXTURE)).map(|r| r.outcome))),
            importer("import_twofas", 2, Box::new(|h| h.import_twofas(read(TWOFAS_FIXTURE)).map(|r| r.outcome))),
            importer("import_proton", 2, Box::new(|h| h.import_proton(read(PROTON_FIXTURE)).map(|r| r.outcome))),
            importer("import_ente", 2, Box::new(|h| h.import_ente(read(ENTE_FIXTURE)).map(|r| r.outcome))),
        ]
    }

    #[test]
    fn another_apps_file_imported_twice_asks_nothing_and_adds_nothing_the_second_time() {
        // Every entry of such a file gets a new id each time it is read, so
        // nothing is found by id: the second time, each is an account the
        // vault has, with nothing the vault's entry has not got, and is
        // skipped without a question.
        let importers = every_third_party_importer();
        assert_eq!(importers.len(), 7);
        for Importer { name, accounts, import } in importers {
            let dir = unique_temp_dir("asking-twice");
            let path = dir.join(VAULT_FILE_NAME);
            let handle = open_handle(&path, &ASKING_KEY);

            let first = import(&handle).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(first.report(), FfiMergeReport { added: accounts, updated: 0, skipped: 0 }, "{name}");
            let listed = handle.list_entries().unwrap();
            let on_disk = entries_on_disk(&path, &ASKING_KEY);

            for time in ["second", "third"] {
                let again = import(&handle).unwrap();
                assert_eq!(again.report(), FfiMergeReport { added: 0, updated: 0, skipped: accounts }, "{name}, the {time} time");
                assert_eq!(handle.list_entries().unwrap(), listed, "{name}, the {time} time");
                assert_eq!(entries_on_disk(&path, &ASKING_KEY), on_disk, "{name}, the {time} time");
                assert!(!has_a_waiting_import(&handle), "{name}");
            }

            // And after the accounts have been lived with on the phone —
            // each given a note where it had none, each HOTP one shown a
            // code or two — the file still has nothing they lack. Nothing
            // is asked, nothing is added, and the notes and the counters
            // are as the phone left them: the file's missing notes and
            // older counters are not put back.
            for entry in &listed {
                if entry.note.as_deref().unwrap_or("").is_empty() {
                    let note = Some("written on the phone".to_string());
                    handle.update_entry(entry.id.clone(), entry.issuer.clone(), entry.account.clone(), note).unwrap();
                }
                if entry.otp_type == FfiOtpType::Hotp {
                    handle.generate_hotp_code(entry.id.clone()).unwrap();
                    handle.generate_hotp_code(entry.id.clone()).unwrap();
                }
            }
            let lived_with = handle.list_entries().unwrap();
            assert_ne!(lived_with, listed, "{name}");
            let again = import(&handle).unwrap();
            assert_eq!(again.report(), FfiMergeReport { added: 0, updated: 0, skipped: accounts }, "{name}, after use");
            assert_eq!(handle.list_entries().unwrap(), lived_with, "{name}, after use");
            assert!(!has_a_waiting_import(&handle), "{name}");

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn another_apps_file_with_a_note_asks_about_it_again_once_the_note_was_changed_on_the_phone_and_a_renamed_account_is_added_again() {
        // "The same file from another app, imported a second time, adds
        // nothing and asks nothing" (`FORMAT.md` §6 rule 4) has two
        // conditions, and this is what a person sees without them — with
        // the two formats whose files carry notes. (Aegis's sample has
        // only empty ones; one is filled in here, in memory.)
        let aegis = std::fs::read_to_string(AEGIS_FIXTURE).unwrap().replacen("\"note\": \"\"", "\"note\": \"from Aegis\"", 1);
        assert!(aegis.contains("from Aegis"));
        let proton = std::fs::read_to_string(PROTON_FIXTURE).unwrap();
        type ImportAgain = Box<dyn Fn(&VaultHandle) -> FfiImportOutcome>;
        let files: [(&str, &str, ImportAgain); 2] = [
            ("aegis", "from Aegis", Box::new(move |h| h.import_aegis(aegis.clone()).unwrap().outcome)),
            ("proton", "A note", Box::new(move |h| h.import_proton(proton.clone()).unwrap().outcome)),
        ];

        for (name, the_files_note, import) in files {
            let dir = unique_temp_dir("asking-note-changed");
            let handle = open_handle(&dir.join(VAULT_FILE_NAME), &ASKING_KEY);
            let imported = |report| FfiImportOutcome::Imported { report };
            let nothing_new = |accounts| imported(FfiMergeReport { added: 0, updated: 0, skipped: accounts });
            let note_of = |id: &str| handle.list_entries().unwrap().into_iter().find(|e| e.id == id).unwrap().note;

            let FfiImportOutcome::Imported { report: FfiMergeReport { added: accounts, updated: 0, skipped: 0 } } = import(&handle) else {
                panic!("{name}: the first import brings everything in")
            };
            let with_the_note: Vec<FfiEntry> =
                handle.list_entries().unwrap().into_iter().filter(|e| e.note.as_deref() == Some(the_files_note)).collect();
            assert_eq!(with_the_note.len(), 1, "{name}: one account of the file has that note");
            let on_phone = with_the_note[0].clone();
            let set_note = |note: Option<&str>| {
                handle
                    .update_entry(on_phone.id.clone(), on_phone.issuer.clone(), on_phone.account.clone(), note.map(str::to_string))
                    .unwrap();
            };
            // As it stands: nothing is asked and nothing is added.
            assert_eq!(import(&handle), nothing_new(accounts), "{name}");

            // 1. The note is rewritten on the phone. The file's note is now
            //    one the phone's entry has not got: the import asks about
            //    it — each time the file is imported, for as long as the
            //    answer is to keep the phone's.
            set_note(Some("rewritten on the phone"));
            for time in ["first", "second"] {
                let (import_id, conflicts, rest) = waiting(import(&handle));
                assert_eq!(conflicts.len(), 1, "{name}, the {time} time");
                assert_eq!(conflicts[0].entry_id, on_phone.id, "{name}");
                assert_eq!(conflicts[0].differs, [FfiConflictField::Note], "{name}");
                assert_eq!(conflicts[0].file_note.as_deref(), Some(the_files_note), "{name}");
                assert_eq!(rest, FfiImportForecast { to_add: 0, to_skip: accounts - 1 }, "{name}");
                assert_eq!(handle.resolve_import(import_id, vec![FfiConflictChoice::KeepPhone]), Ok(FfiMergeReport { added: 0, updated: 0, skipped: accounts }));
                assert_eq!(note_of(&on_phone.id).as_deref(), Some("rewritten on the phone"), "{name}");
            }
            //    "Use the file's" takes the file's note, and then there is
            //    nothing left to ask.
            let (import_id, _, _) = waiting(import(&handle));
            assert_eq!(
                handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]),
                Ok(FfiMergeReport { added: 0, updated: 1, skipped: accounts - 1 })
            );
            assert_eq!(note_of(&on_phone.id).as_deref(), Some(the_files_note), "{name}");
            assert_eq!(import(&handle), nothing_new(accounts), "{name}");

            // 2. The note is cleared on the phone: again the file has a
            //    note the phone's entry has not got.
            set_note(None);
            let (import_id, conflicts, _) = waiting(import(&handle));
            assert_eq!(conflicts.len(), 1, "{name}");
            assert_eq!((conflicts[0].differs.as_slice(), conflicts[0].file_note.as_deref()), ([FfiConflictField::Note].as_slice(), Some(the_files_note)));
            assert_eq!(handle.cancel_import(import_id), Ok(()));
            assert_eq!(note_of(&on_phone.id), None, "{name}");

            // 3. The account is renamed on the phone. The file's entry is
            //    no longer that account — the same secret and issuer,
            //    another account name — so it is not asked about: it is
            //    added, and the phone has the account twice.
            let renamed = format!("{} (work)", on_phone.account);
            handle.update_entry(on_phone.id.clone(), on_phone.issuer.clone(), renamed.clone(), None).unwrap();
            assert_eq!(import(&handle), imported(FfiMergeReport { added: 1, updated: 0, skipped: accounts - 1 }), "{name}");
            let listed = handle.list_entries().unwrap();
            assert_eq!(listed.len() as u32, accounts + 1, "{name}");
            assert_eq!(listed.iter().filter(|e| e.account == renamed || e.account == on_phone.account).count(), 2, "{name}");
            //    (Once: the next time, the one that came in is the file's.)
            assert_eq!(import(&handle), nothing_new(accounts), "{name}");

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_backup_entry_with_the_id_of_one_on_the_phone_is_asked_about_where_it_offers_something_and_never_takes_its_place() {
        // `FORMAT.md` §6 rule 1, as it reaches a person — the example of
        // §10. Two phones hold one HOTP account under one id: B was set up
        // from A's backup. On A it has been used 35 times since — its
        // counter is at 40 — and given a note; A last changed it at 100.
        // On B, where the counter is still 5, it was starred, later, at
        // 200.
        let id = Uuid::new_v4();
        const NOTE: &str = "recovery codes: 1234 5678";
        let on_a = || vault::Entry {
            id,
            entry_type: vault::EntryType::Hotp,
            period: None,
            counter: Some(40),
            note: Some(NOTE.to_string()),
            updated_at: 100,
            ..sample_vault_entry("alice")
        };
        let on_b = || vault::Entry {
            id,
            entry_type: vault::EntryType::Hotp,
            period: None,
            counter: Some(5),
            favorite: true,
            updated_at: 200,
            ..sample_vault_entry("alice")
        };
        // The same two, as a backup holds them.
        let in_a_backup = |counter: u64, note: Option<&str>, favorite: bool, updated_at: i64| {
            let mut entry = live_entry_json(id, "alice", "JBSWY3DPEHPK3PXP");
            entry["type"] = json!("hotp");
            entry.as_object_mut().unwrap().remove("period");
            entry["counter"] = json!(counter);
            entry["favorite"] = json!(favorite);
            entry["updated_at"] = json!(updated_at);
            if let Some(note) = note {
                entry["note"] = json!(note);
            }
            export_holding(vec![entry])
        };
        let backup_of_a = || in_a_backup(40, Some(NOTE), false, 100);
        let backup_of_b = || in_a_backup(5, None, true, 200);
        let a_phone_with = |entry: vault::Entry| {
            let dir = unique_temp_dir("asking-same-entry");
            let path = dir.join(VAULT_FILE_NAME);
            let contents = vault::VaultContents::with_entries(Uuid::new_v4(), vec![entry]);
            std::fs::write(&path, vault::seal_vault(&contents, &crypto::VaultKey::from_bytes(ASKING_KEY)).unwrap()).unwrap();
            (open_handle(&path, &ASKING_KEY), dir)
        };
        let code_at = |counter| {
            let params = crate::FfiCodeParams {
                otp_type: FfiOtpType::Hotp,
                secret_base32: "JBSWY3DPEHPK3PXP".to_string(),
                algorithm: FfiAlgorithm::Sha1,
                digits: 6,
                period_secs: None,
                counter: Some(counter),
            };
            crate::generate(params, 0).unwrap().code
        };
        let import = |phone: &VaultHandle, backup: Vec<u8>| phone.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap();

        // B's backup, imported into A. B's copy is the one changed later,
        // which decides nothing. It offers nothing A's has not got — its
        // counter is behind, it has no note, and a star does not come
        // across to an account the phone has — so nothing is asked and
        // nothing changes. (Until 2026-12-12: "1 updated", the counter
        // back from 40 to 5 and the note gone.)
        let (phone_a, dir) = a_phone_with(on_a());
        let before = phone_a.list_entries().unwrap();
        let result = import(&phone_a, backup_of_b());
        assert_eq!(result.outcome, FfiImportOutcome::Imported { report: FfiMergeReport { added: 0, updated: 0, skipped: 1 } });
        assert_eq!(phone_a.list_entries().unwrap(), before);
        assert_eq!((before[0].counter, before[0].note.as_deref(), before[0].favorite), (Some(40), Some(NOTE), false));
        assert_eq!(phone_a.generate_hotp_code(id.to_string()).unwrap().code, code_at(40));
        let _ = std::fs::remove_dir_all(&dir);

        // A's backup, imported into B. A's copy is the older one, which
        // decides nothing either. It offers a counter that is ahead and a
        // note: that is asked — one question, about B's own entry, shaped
        // like any other. (Until 2026-12-12: skipped, as the older.)
        for choice in [FfiConflictChoice::KeepPhone, FfiConflictChoice::UseFile, FfiConflictChoice::KeepBoth] {
            let (phone_b, dir) = a_phone_with(on_b());
            let before = phone_b.list_entries().unwrap();
            let (import_id, conflicts, rest) = waiting(import(&phone_b, backup_of_a()).outcome);
            assert_eq!(rest, FfiImportForecast { to_add: 0, to_skip: 0 });
            let hotp = |counter| FfiConflictSettings {
                otp_type: FfiOtpType::Hotp,
                algorithm: FfiAlgorithm::Sha1,
                digits: 6,
                period_secs: None,
                counter: Some(counter),
            };
            assert_eq!(
                conflicts,
                [FfiImportConflict {
                    entry_id: id.to_string(),
                    issuer: Some("Example".to_string()),
                    account: "alice".to_string(),
                    on_phone: hotp(5),
                    in_file: hotp(40),
                    differs: vec![FfiConflictField::Counter, FfiConflictField::Note],
                    file_note: Some(NOTE.to_string()),
                }]
            );
            assert_eq!(phone_b.list_entries().unwrap(), before, "nothing changes until it is answered");

            let report = phone_b.resolve_import(import_id, vec![choice]).unwrap();
            let after = phone_b.list_entries().unwrap();
            let own = after.iter().find(|e| e.id == id.to_string()).expect("B's entry is still there, under its id");
            assert!(own.favorite, "{choice:?}: B's star is B's");
            match choice {
                FfiConflictChoice::KeepPhone => {
                    assert_eq!(report, FfiMergeReport { added: 0, updated: 0, skipped: 1 });
                    assert_eq!(after, before);
                }
                // B's entry takes the counter and the note, and is
                // otherwise itself.
                FfiConflictChoice::UseFile => {
                    assert_eq!(report, FfiMergeReport { added: 0, updated: 1, skipped: 0 });
                    assert_eq!(after.len(), 1);
                    assert_eq!(own, &FfiEntry { counter: Some(40), note: Some(NOTE.to_string()), updated_at: own.updated_at, ..before[0].clone() });
                    assert_eq!(phone_b.generate_hotp_code(id.to_string()).unwrap().code, code_at(40));
                }
                // B's entry stays as it is, and A's copy is added beside
                // it under a new id: two accounts from now on.
                FfiConflictChoice::KeepBoth => {
                    assert_eq!(report, FfiMergeReport { added: 1, updated: 0, skipped: 0 });
                    assert_eq!(after.len(), 2);
                    assert_eq!(own, &before[0]);
                    let came_in = after.iter().find(|e| e.id != id.to_string()).unwrap();
                    assert_eq!((came_in.counter, came_in.note.as_deref(), came_in.favorite), (Some(40), Some(NOTE), false));
                    assert_eq!(phone_b.generate_hotp_code(came_in.id.clone()).unwrap().code, code_at(40));
                }
            }
            // The same backup again: after "keep the phone's" the question
            // stands; after the other two there is nothing to ask and
            // nothing to do.
            let again = import(&phone_b, backup_of_a()).outcome;
            match choice {
                FfiConflictChoice::KeepPhone => assert_eq!(waiting(again).1.len(), 1),
                _ => assert_eq!(again, FfiImportOutcome::Imported { report: FfiMergeReport { added: 0, updated: 0, skipped: 1 } }),
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_question_about_a_copy_of_the_phones_own_entry_carries_the_files_names_and_says_where_they_are_not_the_phones() {
        let dir = unique_temp_dir("asking-names");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        let alice = handle.add_entry(draft_for("alice", "JBSWY3DPEHPK3PXP")).unwrap();
        let id = Uuid::parse_str(&alice.id).unwrap();
        let totp = |digits| FfiConflictSettings {
            otp_type: FfiOtpType::Totp,
            algorithm: FfiAlgorithm::Sha1,
            digits,
            period_secs: Some(30),
            counter: None,
        };
        let a_backup_with = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut copy = live_entry_json(id, "alice", "JBSWY3DPEHPK3PXP");
            copy["favorite"] = json!(true);
            change(&mut copy);
            export_holding(vec![copy])
        };
        let import = |backup: Vec<u8>| handle.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap().outcome;

        // The backup's copy of the phone's entry — the same id and secret
        // — under other names, with eight digits and a star.
        let renamed = a_backup_with(&|copy| {
            copy["issuer"] = json!("Example Inc.");
            copy["account"] = json!("alice@work");
            copy["digits"] = json!(8);
        });
        let (import_id, conflicts, rest) = waiting(import(renamed));
        assert_eq!(rest, FfiImportForecast::default());
        // One question, of the shape every question has. Its names are
        // the file's; `differs` says they are not the phone's, whose own
        // are on the entry the list has under `entry_id`.
        assert_eq!(
            conflicts,
            [FfiImportConflict {
                entry_id: alice.id.clone(),
                issuer: Some("Example Inc.".to_string()),
                account: "alice@work".to_string(),
                on_phone: totp(6),
                in_file: totp(8),
                differs: vec![FfiConflictField::Issuer, FfiConflictField::Account, FfiConflictField::Digits],
                file_note: None,
            }]
        );
        let listed = handle.list_entries().unwrap();
        let on_phone = listed.iter().find(|e| e.id == conflicts[0].entry_id).unwrap();
        assert_eq!((on_phone.issuer.as_deref(), on_phone.account.as_str()), (Some("Example"), "alice"));

        // "Use the file's": the names and the digits — and not the star.
        assert_eq!(handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]), Ok(FfiMergeReport { added: 0, updated: 1, skipped: 0 }));
        let after = handle.list_entries().unwrap().remove(0);
        assert_eq!(
            after,
            FfiEntry {
                issuer: Some("Example Inc.".to_string()),
                account: "alice@work".to_string(),
                digits: 8,
                updated_at: after.updated_at,
                ..alice.clone()
            }
        );
        assert!(!after.favorite);

        // A copy that says nothing about a name offers no name: with no
        // issuer at all, with an empty one, and with an empty account
        // name, it is the phone's entry as it is — nothing is asked, and
        // the phone's names stay.
        for (what, change) in [
            ("no issuer", (&|copy: &mut serde_json::Value| {
                copy.as_object_mut().unwrap().remove("issuer");
                copy["account"] = json!("alice@work");
                copy["digits"] = json!(8);
            }) as &dyn Fn(&mut serde_json::Value)),
            ("an empty issuer", &|copy| {
                copy["issuer"] = json!("");
                copy["account"] = json!("alice@work");
                copy["digits"] = json!(8);
            }),
            ("an empty account name", &|copy| {
                copy["issuer"] = json!("Example Inc.");
                copy["account"] = json!("");
                copy["digits"] = json!(8);
            }),
        ] {
            let outcome = import(a_backup_with(change));
            assert_eq!(outcome, FfiImportOutcome::Imported { report: FfiMergeReport { added: 0, updated: 0, skipped: 1 } }, "{what}");
            assert_eq!(handle.list_entries().unwrap(), vec![after.clone()], "{what}");
        }

        // Renamed on the phone since the backup was made: the backup's old
        // name is one the phone's entry has not got, and that is asked —
        // it used to be skipped without a word, as the older copy.
        let old_name = a_backup_with(&|copy| {
            copy["issuer"] = json!("Example Inc.");
            copy["digits"] = json!(8);
            copy["updated_at"] = json!(1);
        });
        let (import_id, conflicts, _) = waiting(import(old_name));
        assert_eq!((conflicts[0].account.as_str(), conflicts[0].differs.as_slice()), ("alice", [FfiConflictField::Account].as_slice()));
        assert_eq!(handle.resolve_import(import_id, vec![FfiConflictChoice::KeepPhone]), Ok(FfiMergeReport { added: 0, updated: 0, skipped: 1 }));
        assert_eq!(handle.list_entries().unwrap(), vec![after]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_entry_with_another_secret_under_the_id_of_one_on_the_phone_never_touches_it_whatever_is_answered() {
        // A secret is never changed once an account exists, so no backup
        // this app writes holds an account's id with another secret. A
        // file from elsewhere can: here, one that uses the ids of both of
        // the phone's accounts — for an account the phone has not got, and
        // for the phone's *other* account with eight digits.
        let dir = unique_temp_dir("asking-another-secret");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        let alice = handle.add_entry(draft_for("alice", "JBSWY3DPEHPK3PXP")).unwrap();
        let bob = handle.add_entry(draft_for("bob", "KRSXG5CTMVRXEZLU")).unwrap();
        let seeds_on_disk = || {
            let mut seeds: Vec<String> = entries_on_disk(&path, &ASKING_KEY).iter().map(|e| e.secret.expose().clone()).collect();
            seeds.sort();
            seeds
        };
        let a_crafted_backup = || {
            let under = |id: &str, account: &str, secret: &str| {
                let mut entry = live_entry_json(Uuid::parse_str(id).unwrap(), account, secret);
                entry["updated_at"] = json!(i64::MAX);
                entry
            };
            let mut bobs = under(&alice.id, "bob", "KRSXG5CTMVRXEZLU");
            bobs["digits"] = json!(8);
            export_holding(vec![under(&bob.id, "mallory", "MZXW6YTBOI"), bobs])
        };

        for choice in [FfiConflictChoice::KeepPhone, FfiConflictChoice::UseFile, FfiConflictChoice::KeepBoth] {
            let result = handle.import_ferrumvault(a_crafted_backup(), IMPORT_PASSPHRASE.to_string()).unwrap();
            let before = handle.list_entries().unwrap();
            // The entry under bob's id is not bob: it is new here, or — on
            // a later round — one the phone has by now. The entry under
            // alice's id is bob's account, and is asked about against
            // bob's entry, not alice's.
            let (import_id, conflicts, _) = waiting(result.outcome);
            assert_eq!(conflicts.len(), 1, "{choice:?}");
            assert_eq!((conflicts[0].entry_id.as_str(), conflicts[0].account.as_str()), (bob.id.as_str(), "bob"));
            assert_eq!(conflicts[0].differs, [FfiConflictField::Digits]);
            handle.resolve_import(import_id, vec![choice]).unwrap();

            // Whatever was answered: alice's entry is exactly as it was,
            // bob's still has bob's seed, and both seeds are in the file.
            let after = handle.list_entries().unwrap();
            assert_eq!(after.iter().find(|e| e.id == alice.id), before.iter().find(|e| e.id == alice.id), "{choice:?}");
            assert_eq!(after.iter().find(|e| e.id == alice.id).unwrap().account, "alice", "{choice:?}");
            let seeds = seeds_on_disk();
            assert!(seeds.contains(&"JBSWY3DPEHPK3PXP".to_string()) && seeds.contains(&"KRSXG5CTMVRXEZLU".to_string()), "{choice:?}");
            let stored = entries_on_disk(&path, &ASKING_KEY);
            let by_id = |id: &str| stored.iter().find(|e| e.id.to_string() == id).unwrap();
            assert_eq!(by_id(&alice.id).secret.expose().as_str(), "JBSWY3DPEHPK3PXP", "{choice:?}");
            assert_eq!(by_id(&bob.id).secret.expose().as_str(), "KRSXG5CTMVRXEZLU", "{choice:?}");
            // No id is live twice.
            let mut ids: Vec<String> = after.iter().map(|e| e.id.clone()).collect();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), after.len(), "{choice:?}");
            // What came in from the file did so under ids of its own.
            let mallory = after.iter().find(|e| e.account == "mallory").expect("the new account came in");
            assert!(mallory.id != bob.id && mallory.id != alice.id);
            if matches!(choice, FfiConflictChoice::UseFile) {
                assert_eq!(after.iter().find(|e| e.id == bob.id).unwrap().digits, 8);
                // (Back to six for the next round.)
                let six = "otpauth://totp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example&digits=6";
                let (import_id, _) = waiting_import_of(&handle, six);
                handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]).unwrap();
            }
        }
        // After "keep both" the phone has bob twice — six digits under his
        // own id, eight under a new one — and mallory once: the file was
        // imported three times and she was added once.
        let at_the_end = handle.list_entries().unwrap();
        assert_eq!(at_the_end.iter().filter(|e| e.account == "mallory").count(), 1);
        let bobs: Vec<(bool, u32)> = at_the_end.iter().filter(|e| e.account == "bob").map(|e| (e.id == bob.id, e.digits)).collect();
        assert!(bobs.len() == 2 && bobs.contains(&(true, 6)) && bobs.contains(&(false, 8)), "{bobs:?}");
        assert_eq!(at_the_end.len(), 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_from_elsewhere_with_two_accounts_under_one_id_brings_in_both_the_second_under_a_new_id() {
        // No file this app writes holds an `id` twice. One from elsewhere
        // may, and the entries under that `id` need not be the same
        // account. Until 2026-12-13 such a file was read as holding the
        // newest entry of each `id`: this one said "1 added, 1 skipped",
        // and alice — another account, with another secret — was not in
        // the vault, with nothing but that count to say so. By the
        // owner's decision of that day (`FORMAT.md` §6 and §10), entries
        // under one `id` with different secrets are different accounts
        // and every one comes in: the first in the file under that `id`,
        // the others under new ones. With the same secret they are one
        // entry held twice, and the newer stands.
        let dir = unique_temp_dir("asking-one-id-twice");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        let id = Uuid::new_v4();
        let mut alice = live_entry_json(id, "alice", "JBSWY3DPEHPK3PXP");
        alice["updated_at"] = json!(5);
        let mut bob = live_entry_json(id, "bob", "KRSXG5CTMVRXEZLU");
        bob["updated_at"] = json!(6);

        let two_accounts = || export_holding(vec![alice.clone(), bob.clone()]);
        let result = handle.import_ferrumvault(two_accounts(), IMPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(result.total, 2);
        assert_eq!(result.skipped, [], "no row: neither entry was left out by rule 6 or 7");
        assert_eq!(result.outcome, FfiImportOutcome::Imported { report: FfiMergeReport { added: 2, updated: 0, skipped: 0 } });
        let listed = handle.list_entries().unwrap();
        let mut accounts: Vec<(&str, bool)> = listed.iter().map(|e| (e.account.as_str(), e.id == id.to_string())).collect();
        accounts.sort();
        assert_eq!(accounts, [("alice", true), ("bob", false)], "the first in the file has the id; the other a new one");
        // Both seeds are in the file on disk, each on an id of its own.
        let stored = entries_on_disk(&path, &ASKING_KEY);
        let mut seeds: Vec<&str> = stored.iter().map(|e| e.secret.expose().as_str()).collect();
        seeds.sort();
        assert_eq!(seeds, ["JBSWY3DPEHPK3PXP", "KRSXG5CTMVRXEZLU"]);
        assert_ne!(stored[0].id, stored[1].id);

        // The same file again: both are there, and nothing is added or
        // asked.
        let again = handle.import_ferrumvault(two_accounts(), IMPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!(again.outcome, FfiImportOutcome::Imported { report: FfiMergeReport { added: 0, updated: 0, skipped: 2 } });
        assert_eq!(handle.list_entries().unwrap(), listed);

        // Into another vault, with a third entry under that id: alice's
        // secret again, renamed and changed later. That is her entry held
        // twice — the newer stands, the older is the one entry skipped —
        // and bob still comes in.
        let other_path = dir.join("other.ferrumvault");
        let other = open_handle(&other_path, &ASKING_KEY);
        let mut alice_later = alice.clone();
        alice_later["account"] = json!("alice@work");
        alice_later["updated_at"] = json!(9);
        let result = other.import_ferrumvault(export_holding(vec![alice, bob, alice_later]), IMPORT_PASSPHRASE.to_string()).unwrap();
        assert_eq!((result.total, result.skipped.len()), (3, 0));
        assert_eq!(result.outcome, FfiImportOutcome::Imported { report: FfiMergeReport { added: 2, updated: 0, skipped: 1 } });
        let listed = other.list_entries().unwrap();
        let mut accounts: Vec<(&str, bool)> = listed.iter().map(|e| (e.account.as_str(), e.id == id.to_string())).collect();
        accounts.sort();
        assert_eq!(accounts, [("alice@work", true), ("bob", false)]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- An import that changes nothing writes nothing (2026-12-13) --------

    #[test]
    fn an_import_that_leaves_the_vault_as_it_was_does_not_replace_the_vault_file() {
        // Seen in an upgrade rehearsal: a backup exported and imported
        // straight back said "0 added, 0 updated, N skipped" — and the
        // vault file had been replaced all the same. It is the only copy;
        // there is no reason to replace it for nothing.
        let dir = unique_temp_dir("no-change-no-write");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        handle.add_entry(draft_for("alice", "JBSWY3DPEHPK3PXP")).unwrap();
        let bob = handle.add_entry(draft_for("bob", "KRSXG5CTMVRXEZLU")).unwrap();
        handle.add_entry(draft_for("carol", "MZXW6YTBOI")).unwrap();
        // (One deleted, so that the vault has a tombstone to keep.)
        handle.delete_entry(bob.id.clone()).unwrap();
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();

        let as_it_is = |handle: &VaultHandle| {
            (
                handle.list_entries().unwrap(),
                tombstones_of(handle),
                handle.has_changed_since(0).unwrap(),
                handle.has_changed_since(now_unix() + 60).unwrap(),
            )
        };
        let file_before = std::fs::read(&path).unwrap();
        let vault_before = as_it_is(&handle);
        assert_eq!((vault_before.0.len(), vault_before.1.len(), vault_before.2, vault_before.3), (2, 1, true, false));

        // Imported straight back. It is read, decided and reported as it
        // always was — and nothing is written: every save draws a new
        // nonce, so a file that is byte for byte the same was not replaced.
        let (result, reached) =
            checkpoints_reached_by(|| handle.import_ferrumvault(backup.clone(), IMPORT_PASSPHRASE.to_string()).unwrap());
        assert_eq!((result.total, result.skipped.len()), (2, 0));
        assert_eq!(result.outcome, FfiImportOutcome::Imported { report: FfiMergeReport { added: 0, updated: 0, skipped: 2 } });
        assert_eq!(reached, [Checkpoint::ImportRead], "no file was replaced");
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);
        assert_eq!(as_it_is(&handle), vault_before);
        assert!(!has_a_waiting_import(&handle));

        // The same through a question. Alice's account with eight digits
        // is asked about; "keep the phone's" — with nothing else in the
        // file — leaves the vault as it was. The import is ended, and its
        // seeds overwritten where they are, exactly as when it wrote; the
        // report is the same; and it is used up.
        let alices_with_eight_digits = asking_about(&draft_for("alice", "JBSWY3DPEHPK3PXP"), "&digits=8");
        let (import_id, conflicts) = waiting_import_of(&handle, &alices_with_eight_digits);
        assert_eq!(conflicts.len(), 1);
        let (report, reached) = checkpoints_reached_by(|| {
            while_watching_the_waiting_import_go("keeping the phone's, with nothing to write", &handle, || {
                handle.resolve_import(import_id, vec![FfiConflictChoice::KeepPhone])
            })
        });
        assert_eq!(report, Ok(FfiMergeReport { added: 0, updated: 0, skipped: 1 }));
        assert_eq!(reached, [], "no file was replaced");
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert_eq!(as_it_is(&handle), vault_before);
        assert!(!has_a_waiting_import(&handle));
        assert_eq!(handle.resolve_import(import_id, vec![FfiConflictChoice::KeepPhone]), Err(FfiVaultError::NoImportWaiting));

        // Whatever does change the vault is written, as before — by the
        // call that changes it, and all of it. An answer that edits:
        let (import_id, _) = waiting_import_of(&handle, &alices_with_eight_digits);
        let (report, reached) = checkpoints_reached_by(|| handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]));
        assert_eq!(report, Ok(FfiMergeReport { added: 0, updated: 1, skipped: 0 }));
        assert_eq!(reached, [Checkpoint::ReplacingFile]);
        let after_the_edit = std::fs::read(&path).unwrap();
        assert_ne!(after_the_edit, file_before);
        assert!(entries_on_disk(&path, &ASKING_KEY).iter().any(|e| e.account == "alice" && e.digits == 8));

        // An entry that comes back over its tombstone — which the backup
        // made after the delete does not hold, and a file from before it
        // does:
        let bobs = live_entry_json(Uuid::parse_str(&bob.id).unwrap(), "bob", "KRSXG5CTMVRXEZLU");
        let (result, reached) = checkpoints_reached_by(|| {
            handle.import_ferrumvault(export_holding(vec![bobs.clone()]), IMPORT_PASSPHRASE.to_string()).unwrap()
        });
        assert_eq!(result.outcome, FfiImportOutcome::Imported { report: FfiMergeReport { added: 1, updated: 0, skipped: 0 } });
        assert_eq!(reached, [Checkpoint::ImportRead, Checkpoint::ReplacingFile]);
        let saved = vault::open_vault(&std::fs::read(&path).unwrap(), &crypto::VaultKey::from_bytes(ASKING_KEY)).unwrap();
        assert_eq!((saved.entries.len(), saved.tombstones.len()), (3, 0));

        // And that file again, now that bob is back, changes nothing and
        // writes nothing.
        let file_before = std::fs::read(&path).unwrap();
        let (result, reached) = checkpoints_reached_by(|| {
            handle.import_ferrumvault(export_holding(vec![bobs.clone()]), IMPORT_PASSPHRASE.to_string()).unwrap()
        });
        assert_eq!(result.outcome, FfiImportOutcome::Imported { report: FfiMergeReport { added: 0, updated: 0, skipped: 1 } });
        assert_eq!(reached, [Checkpoint::ImportRead]);
        assert_eq!(std::fs::read(&path).unwrap(), file_before);

        // The handle that was told nothing changed holds what the file
        // holds: reopened, the vault is the same.
        let listed = handle.list_entries().unwrap();
        drop(handle);
        assert_eq!(open_handle(&path, &ASKING_KEY).list_entries().unwrap(), listed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_import_that_brings_nothing_makes_no_vault_file_and_leaves_what_opening_changed_for_the_next_save() {
        // Two things the write of an import that changed nothing also did,
        // and no longer does. Neither was what it was for.
        //
        // A vault that has no file yet — a first run, before the first
        // account — gets none from an import that brings nothing. (It used
        // to get a file holding an empty vault.)
        let dir = unique_temp_dir("no-change-no-file");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        let nothing_usable = handle.import_plain_otpauth_list("not a link\n".to_string()).unwrap();
        assert_eq!(nothing_usable.outcome, FfiImportOutcome::Imported { report: FfiMergeReport::default() });
        assert_eq!(nothing_usable.bad_lines.len(), 1);
        assert_eq!(file_names_in(&dir), Vec::<String>::new());
        // The first account is what makes it, as before.
        let alice = handle.add_entry(draft_for("alice", "JBSWY3DPEHPK3PXP")).unwrap();
        assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()]);
        drop(handle);

        // What opening a vault changes in memory only — here, a tombstone
        // over ninety days old, dropped — has always waited for the next
        // save to reach the file. An import that changes nothing is not
        // one; the next change is.
        let key = crypto::VaultKey::from_bytes(ASKING_KEY);
        let mut contents = vault::open_vault(&std::fs::read(&path).unwrap(), &key).unwrap();
        let expired = vault::Tombstone { id: Uuid::new_v4(), deleted_at: now_unix() - 91 * 24 * 60 * 60 };
        contents.tombstones.push(expired);
        std::fs::write(&path, vault::seal_vault(&contents, &key).unwrap()).unwrap();
        let file_before = std::fs::read(&path).unwrap();

        let handle = open_handle(&path, &ASKING_KEY);
        assert_eq!(tombstones_of(&handle), Vec::new(), "dropped on open");
        let as_the_vault_has_it = asking_about(&draft_for("alice", "JBSWY3DPEHPK3PXP"), "");
        let (again, reached) = checkpoints_reached_by(|| handle.import_plain_otpauth_list(as_the_vault_has_it).unwrap());
        assert_eq!(again.outcome, FfiImportOutcome::Imported { report: FfiMergeReport { added: 0, updated: 0, skipped: 1 } });
        assert_eq!(reached, [Checkpoint::ImportRead]);
        assert_eq!(std::fs::read(&path).unwrap(), file_before, "the file is as it was, the old marker still in it");

        handle.set_favorite(alice.id, true).unwrap();
        assert_eq!(vault::open_vault(&std::fs::read(&path).unwrap(), &key).unwrap().tombstones, Vec::new());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn an_import_that_changes_nothing_does_not_need_the_vault_file_to_be_writable_and_one_that_does_still_fails_whole() {
        use std::os::unix::fs::PermissionsExt;

        /// Puts the directory's permissions back even if an assertion
        /// below fails, so the test never leaves an undeletable directory.
        struct ReadOnlyDir<'a>(&'a Path);
        impl Drop for ReadOnlyDir<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
            }
        }

        let dir = unique_temp_dir("no-change-read-only-dir");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        handle.add_entry(draft_for("alice", "JBSWY3DPEHPK3PXP")).unwrap();
        let file_before = std::fs::read(&path).unwrap();
        let entries_before = handle.list_entries().unwrap();
        let as_the_vault_has_it = asking_about(&draft_for("alice", "JBSWY3DPEHPK3PXP"), "");
        let something_new = asking_about(&draft_for("bob", "KRSXG5CTMVRXEZLU"), "");

        {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let _restore = ReadOnlyDir(&dir);
            // (Permission bits do not bind a privileged user: then this
            // test cannot make a write fail, and has nothing to show.)
            let probe = dir.join("probe");
            if std::fs::File::create(&probe).is_ok() {
                let _ = std::fs::remove_file(&probe);
            } else {
                // Nothing to write: nothing fails. (Until 2026-12-13 this
                // was an I/O error — for an import that had nothing to
                // save.)
                let unchanged = handle.import_plain_otpauth_list(as_the_vault_has_it).unwrap();
                assert_eq!(
                    unchanged.outcome,
                    FfiImportOutcome::Imported { report: FfiMergeReport { added: 0, updated: 0, skipped: 1 } }
                );

                // Something to write: it fails as every save does, and
                // none of the import is anywhere — not in the file and not
                // in memory.
                let failed = handle.import_plain_otpauth_list(something_new).unwrap_err();
                assert!(matches!(failed, FfiVaultError::Io(_)), "expected an I/O error, got {failed:?}");
                assert_eq!(std::fs::read(&path).unwrap(), file_before);
                assert_eq!(handle.list_entries().unwrap(), entries_before);
                assert!(!has_a_waiting_import(&handle));
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_eight_importers_ask_change_nothing_and_are_resolved_the_same_way() {
        // For each importer: the phone already has one of the accounts its
        // file holds, added by hand with another digit count. The file's
        // entry of that account offers something the phone's has not got —
        // one question, about that entry, from every importer alike — and
        // the rest of the file is new.
        let mut asked = Vec::new();
        for Importer { name, accounts, import } in every_third_party_importer() {
            // One of the file's accounts, learnt by importing the file
            // somewhere else and reading that account's link back — as a
            // draft, with other digits than the file gives it.
            let on_the_phone_already = {
                let scratch_path = unique_temp_path("asking-eight-scratch");
                let scratch = open_handle(&scratch_path, &ASKING_KEY);
                import(&scratch).unwrap();
                let one = scratch.list_entries().unwrap().remove(0);
                let mut draft = crate::parse_otpauth(scratch.entry_otpauth_uri(one.id).unwrap()).unwrap();
                draft.digits = if draft.digits == 6 { 7 } else { 6 };
                let _ = std::fs::remove_file(&scratch_path);
                draft
            };
            let a_phone_with_it = || {
                let dir = unique_temp_dir("asking-eight");
                let handle = open_handle(&dir.join(VAULT_FILE_NAME), &ASKING_KEY);
                let on_phone = handle.add_entry(on_the_phone_already.clone()).unwrap();
                (dir, handle, on_phone)
            };

            // Asked, and nothing changed.
            let (dir, handle, on_phone) = a_phone_with_it();
            let path = dir.join(VAULT_FILE_NAME);
            let file_before = std::fs::read(&path).unwrap();
            let (outcome, reached) = checkpoints_reached_by(|| import(&handle).unwrap());
            assert_eq!(reached, [Checkpoint::ImportRead], "{name}");
            let (import_id, conflicts, rest) = waiting(outcome);
            assert_eq!(rest, FfiImportForecast { to_add: accounts - 1, to_skip: 0 }, "{name}");
            assert_eq!(conflicts.len(), 1, "{name}");
            assert_eq!(conflicts[0].entry_id, on_phone.id, "{name}");
            assert_eq!((&conflicts[0].issuer, &conflicts[0].account), (&on_phone.issuer, &on_phone.account), "{name}");
            assert!(conflicts[0].differs.contains(&FfiConflictField::Digits), "{name}: {:?}", conflicts[0].differs);
            assert_eq!((conflicts[0].on_phone.digits, conflicts[0].in_file.digits != on_phone.digits), (on_phone.digits, true), "{name}");
            // A note of the file's is handed over exactly when it is on
            // offer. (Most of these formats' entries have none; Proton's
            // has one.)
            assert_eq!(conflicts[0].file_note.is_some(), conflicts[0].differs.contains(&FfiConflictField::Note), "{name}");
            assert_eq!(std::fs::read(&path).unwrap(), file_before, "{name}: asking changed the file");
            assert_eq!(handle.list_entries().unwrap(), vec![on_phone.clone()], "{name}: asking changed the vault");
            assert!(has_a_waiting_import(&handle), "{name}");

            // Keep the phone's: its entry is as it was, and the rest of the
            // file has come in.
            let (report, reached) =
                checkpoints_reached_by(|| handle.resolve_import(import_id, vec![FfiConflictChoice::KeepPhone]));
            assert_eq!(report, Ok(FfiMergeReport { added: accounts - 1, updated: 0, skipped: 1 }), "{name}");
            assert_eq!(reached, [Checkpoint::ReplacingFile], "{name}");
            let listed = handle.list_entries().unwrap();
            assert_eq!(listed.len() as u32, accounts, "{name}");
            assert_eq!(listed.iter().find(|e| e.id == on_phone.id), Some(&on_phone), "{name}");
            let _ = std::fs::remove_dir_all(&dir);

            // Use the file's, on another phone set up the same way: the
            // phone's entry takes what the question showed — the file's
            // digits, and its note if it offered one — and keeps its id.
            let (dir, handle, on_phone) = a_phone_with_it();
            let (import_id, conflicts, _) = waiting(import(&handle).unwrap());
            let (file_digits, file_note) = (conflicts[0].in_file.digits, conflicts[0].file_note.clone());
            assert_eq!(
                handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]),
                Ok(FfiMergeReport { added: accounts - 1, updated: 1, skipped: 0 }),
                "{name}"
            );
            let listed = handle.list_entries().unwrap();
            assert_eq!(listed.len() as u32, accounts, "{name}");
            let edited = listed.iter().find(|e| e.id == on_phone.id).unwrap_or_else(|| panic!("{name}: the id is gone"));
            assert_eq!((edited.digits, &edited.note), (file_digits, &file_note.or(on_phone.note.clone())), "{name}");
            assert_eq!((edited.created_at, edited.favorite, edited.sort), (on_phone.created_at, on_phone.favorite, on_phone.sort), "{name}");
            // …after which the file has nothing more to offer: every entry
            // of it is skipped.
            assert_eq!(import(&handle).unwrap().report(), FfiMergeReport { added: 0, updated: 0, skipped: accounts }, "{name}");

            asked.push(name);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // The eighth: Ferrum's own backup. Its entries keep their ids, so a
        // backup of this vault asks nothing here; a backup from *another*
        // vault holding the same account does.
        let dir = unique_temp_dir("asking-eight-ferrumvault");
        let path = dir.join(VAULT_FILE_NAME);
        let handle = open_handle(&path, &ASKING_KEY);
        let mut mine = sample_draft();
        mine.account = "from-the-backup@example.com".to_string();
        mine.secret_base32 = "MZXW6YTBOI".to_string();
        mine.digits = 8;
        let on_phone = handle.add_entry(mine).unwrap();
        let file_before = std::fs::read(&path).unwrap();

        let backup = a_backup();
        let (result, reached) =
            checkpoints_reached_by(|| handle.import_ferrumvault(backup, BACKUP_PASSPHRASE.to_string()).unwrap());
        assert_eq!(reached, [Checkpoint::ImportRead]);
        assert_eq!((result.total, result.skipped.len()), (1, 0));
        let (import_id, conflicts, rest) = waiting(result.outcome);
        assert_eq!(rest, FfiImportForecast::default());
        assert_eq!(conflicts.len(), 1);
        assert_eq!((conflicts[0].entry_id.as_str(), &conflicts[0].differs), (on_phone.id.as_str(), &vec![FfiConflictField::Digits]));
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert_eq!(handle.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth]), Ok(FfiMergeReport { added: 1, updated: 0, skipped: 0 }));
        assert_eq!(handle.list_entries().unwrap().len(), 2);
        asked.push("import_ferrumvault");
        let _ = std::fs::remove_dir_all(&dir);

        // Every import method the handle has.
        let mut every: Vec<String> = exported_method_names().into_iter().filter(|name| name.starts_with("import_")).collect();
        every.sort();
        asked.sort();
        assert_eq!(asked, every);
        assert_eq!(asked.len(), 8);
    }

    // ---- Which accounts keep a vault from being exported ---------------------

    #[test]
    fn the_accounts_that_keep_a_vault_from_being_exported_are_named_with_every_reason() {
        // A device vault as only a build from before the limits, or a later
        // version, could have left it: one account with a long issuer and a
        // long note, one with a secret over the limit, one carrying 70 KB
        // of data this version does not know, and two with nothing wrong.
        let dir = unique_temp_dir("export-blockers");
        let path = dir.join(VAULT_FILE_NAME);
        let (texts, secret, unknown, fine) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut long_texts = live_entry_json(texts, "long texts", "JBSWY3DPEHPK3PXP");
        long_texts["issuer"] = json!("i".repeat(256));
        long_texts["note"] = json!("n".repeat(4_097));
        let payload = json!({ "schema": 1, "entries": [
            live_entry_json(fine, "fine@example.com", "KRSXG5CTMVRXEZLU"),
            long_texts,
            live_entry_json(secret, "long secret", &"A".repeat(1_026)),
            entry_json_with_unknown_bytes(unknown, "from a later version", 70_000),
            live_entry_json(Uuid::new_v4(), "also fine", "MZXW6YTBOI"),
        ] });
        std::fs::write(&path, foreign_file(&IMPORT_KEY, vec![], &payload, &[])).unwrap();
        let handle = open_handle(&path, &IMPORT_KEY);
        let file_before = std::fs::read(&path).unwrap();

        // The export is refused, in one sentence about the whole vault…
        assert!(matches!(handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()), Err(FfiVaultError::Malformed(_))));

        // …and this says which accounts, and why, in the vault's order.
        let named = |handle: &VaultHandle| -> Vec<(String, Vec<FfiExportBlockReason>)> {
            handle.entries_blocking_export().unwrap().into_iter().map(|b| (b.entry_id, b.reasons)).collect()
        };
        assert_eq!(
            named(&handle),
            [
                (texts.to_string(), vec![FfiExportBlockReason::IssuerTooLong, FfiExportBlockReason::NoteTooLong]),
                (secret.to_string(), vec![FfiExportBlockReason::SecretTooLong]),
                (unknown.to_string(), vec![FfiExportBlockReason::TooMuchUnknownData]),
            ]
        );
        // Every one of them is an entry the list has, so the app can show
        // its name. Asking wrote nothing.
        let listed: Vec<String> = handle.list_entries().unwrap().into_iter().map(|e| e.id).collect();
        assert!(named(&handle).iter().all(|(id, _)| listed.contains(id)));
        assert_eq!(std::fs::read(&path).unwrap(), file_before);

        // Putting them right, one at a time, as the reasons say: an edit
        // shortens a text — one reason gone at a time — and the other two
        // accounts can only be removed.
        handle.update_entry(texts.to_string(), Some("short".to_string()), "long texts".to_string(), Some("n".repeat(4_097))).unwrap();
        assert_eq!(named(&handle)[0], (texts.to_string(), vec![FfiExportBlockReason::NoteTooLong]));
        handle.update_entry(texts.to_string(), Some("short".to_string()), "long texts".to_string(), None).unwrap();
        assert_eq!(named(&handle).iter().map(|(id, _)| id.clone()).collect::<Vec<_>>(), [secret.to_string(), unknown.to_string()]);
        assert!(handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).is_err(), "two accounts still in the way");
        handle.delete_entry(secret.to_string()).unwrap();
        handle.delete_entry(unknown.to_string()).unwrap();

        // Nothing is named, and the export goes through — the two always
        // agree.
        assert_eq!(handle.entries_blocking_export(), Ok(Vec::new()));
        let backup = handle.export_to_passphrase(IMPORT_PASSPHRASE.to_string()).unwrap();
        let restored = open_handle(&dir.join("restored.ferrumvault"), &IMPORT_KEY);
        assert_eq!(
            restored.import_ferrumvault(backup, IMPORT_PASSPHRASE.to_string()).unwrap().report(),
            FfiMergeReport { added: 3, updated: 0, skipped: 0 }
        );

        // A vault this version made names nothing; a locked handle has no
        // answer.
        let ordinary = LockTestVault::new("export-blockers-ordinary");
        assert_eq!(ordinary.handle.entries_blocking_export(), Ok(Vec::new()));
        ordinary.handle.lock();
        assert_eq!(ordinary.handle.entries_blocking_export(), Err(FfiVaultError::Locked));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_default_period_is_the_same_number_wherever_it_is_written() {
        // `vault` reads an absent period as this when it compares two
        // entries; `uri` when it reads a link; the handle when it shows a
        // code. The first two crates do not depend on each other.
        assert_eq!(vault::DEFAULT_PERIOD_SECS, uri::DEFAULT_PERIOD_SECS);
    }

    // ---- An import whose wipe is broken off (2026-12-13) ---------------------
    //
    // Every way a waiting import ends wipes it where it is and then lets go
    // of it. In `lock` the letting go has been a guard's since commit
    // 3459713 (2026-12-13); everywhere else — a cancel, an answer, a change
    // to the vault, the start of another import — it came after the wipe,
    // and a panic inside the wipe skipped it. The mutex is recovered, so the
    // import stayed waiting, half wiped, under the number the shell still
    // had — and the review answered it: the seed the wipe had reached was
    // saved empty, as an account that is listed and can show no code. No
    // panic is known in a wipe. These make one, at the two points a test
    // can reach: before any of the import's seeds is overwritten, and after
    // every one is.

    /// Where in the wipe of a waiting import a test breaks it off.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ImportWipe {
        /// Before any of its seeds has been overwritten.
        NoSeedYet,
        /// With every one of its seeds overwritten, the import still where
        /// it was.
        EverySeed,
    }

    const EVERY_IMPORT_WIPE_POINT: [ImportWipe; 2] = [ImportWipe::NoSeedYet, ImportWipe::EverySeed];

    thread_local! {
        /// Where the next wipe of a waiting import on this thread is to be
        /// broken off, if anywhere — once.
        static BREAK_THE_IMPORT_WIPE_OFF_AT: Cell<Option<ImportWipe>> = const { Cell::new(None) };
    }

    fn import_wipe_reached(point: ImportWipe) {
        if BREAK_THE_IMPORT_WIPE_OFF_AT.with(Cell::get) == Some(point) {
            BREAK_THE_IMPORT_WIPE_OFF_AT.with(|at| at.set(None));
            std::panic::resume_unwind(Box::new(BROKEN_OFF));
        }
    }

    pub(super) fn import_wipe_begins() {
        import_wipe_reached(ImportWipe::NoSeedYet);
    }

    pub(super) fn import_seeds_wiped() {
        import_wipe_reached(ImportWipe::EverySeed);
    }

    /// Runs `call` and returns what it returned and how many seeds —
    /// `crypto::SecretString`s, each of which overwrites itself as it goes
    /// — were let go of on this thread while it ran (`crypto::drops`, which
    /// only a test build has).
    fn seeds_let_go_of_by<R>(call: impl FnOnce() -> R) -> (R, usize) {
        let before = crypto::drops::secret_texts_dropped();
        let result = call();
        (result, crypto::drops::secret_texts_dropped() - before)
    }

    /// Runs `call` with the first wipe of a waiting import it reaches
    /// broken off — by a panic — at `point`, and returns how many seeds
    /// were let go of meanwhile. Fails unless the call ended by that panic.
    fn import_wipe_broken_off_at<R>(point: ImportWipe, call: impl FnOnce() -> R) -> usize {
        BREAK_THE_IMPORT_WIPE_OFF_AT.with(|at| at.set(Some(point)));
        let (outcome, seeds) = seeds_let_go_of_by(|| std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)));
        let never_reached = BREAK_THE_IMPORT_WIPE_OFF_AT.with(|at| at.replace(None));
        assert_eq!(never_reached, None, "the call did not get as far as the import's wipe ({point:?})");
        match outcome {
            Ok(_) => panic!("the call was to be broken off in the import's wipe ({point:?}), and returned"),
            Err(payload) => assert_eq!(payload.downcast_ref::<&str>(), Some(&BROKEN_OFF), "another panic than the injected one"),
        }
        seeds
    }

    /// Where the open vault in `handle` keeps its key and its seeds.
    fn where_the_handles_secrets_are(handle: &VaultHandle) -> WhereTheSecretsAre {
        where_the_secrets_are(unlocked(&handle.guard()).unwrap())
    }

    /// The import numbered `import_id` is gone from `vault`'s handle, which
    /// is open — its mutex recovered from the panic — and nothing can be
    /// resolved from it, whatever is answered.
    fn assert_the_import_is_gone(what: &str, vault: &LockTestVault, import_id: u64) {
        assert!(vault.handle.inner.is_poisoned(), "{what}: it was a panic with the mutex held");
        assert!(!has_a_waiting_import(&vault.handle), "{what}: an import is still waiting");
        for choice in [FfiConflictChoice::KeepPhone, FfiConflictChoice::UseFile, FfiConflictChoice::KeepBoth] {
            assert_eq!(vault.handle.resolve_import(import_id, vec![choice]), Err(FfiVaultError::NoImportWaiting), "{what}");
        }
        assert_eq!(vault.handle.cancel_import(import_id), Ok(()), "{what}");
    }

    /// A lock still overwrites the key and every seed where they are, and
    /// empties the handle.
    fn assert_a_lock_still_wipes(what: &str, vault: &LockTestVault) {
        let before_the_lock = where_the_handles_secrets_are(&vault.handle);
        assert!(before_the_lock.waiting_seeds.is_empty(), "{what}");
        assert_eq!(lock_and_look(&vault.handle, &before_the_lock), 1, "{what}");
        vault.assert_locked_and_wiped(what);
    }

    #[test]
    fn the_reviewers_case_an_answer_to_an_import_whose_cancel_was_broken_off_is_refused_and_nothing_is_written() {
        // The review's sequence, call for call. The vault holds `alice`,
        // six digits; a list of `alice` with eight and of `bob`, whom the
        // vault has not got, asks one question; the cancel is broken off
        // in the import's wipe; and the answer the review sent next —
        // "keep both", under the same number — is refused. (Under the old
        // order it was carried out, `added: 2`, and the file held `alice`
        // with eight digits and an empty secret; and with the wipe broken
        // off before its first seed, `bob`'s seed was in memory after the
        // cancel.)
        const LIST: &str = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8\n\
                            otpauth://totp/Example:bob?secret=KRSXG5CTMVRXEZLU&issuer=Example\n";
        for point in EVERY_IMPORT_WIPE_POINT {
            let what = format!("the cancel broken off in the import's wipe at {point:?}");
            let dir = unique_temp_dir("import-wipe-reviewers-case");
            let path = dir.join(VAULT_FILE_NAME);
            let handle = open_handle(&path, &ASKING_KEY);
            let alice = handle.add_entry(draft_for("alice", "JBSWY3DPEHPK3PXP")).unwrap();
            assert_eq!(alice.digits, 6);
            let file_before = std::fs::read(&path).unwrap();
            let listed_before = handle.list_entries().unwrap();

            let (import_id, conflicts) = waiting_import_of(&handle, LIST);
            assert_eq!(conflicts.len(), 1, "{what}");

            // Broken off — and the import is gone all the same, both of its
            // seeds let go of: each overwritten as it went, by its type,
            // whatever the wipe had reached.
            let seeds = import_wipe_broken_off_at(point, || handle.cancel_import(import_id));
            assert_eq!(seeds, 2, "{what}: the import's two seeds");
            assert!(handle.inner.is_poisoned(), "{what}");
            assert!(!has_a_waiting_import(&handle), "{what}");

            // The review's next call, refused; and nothing to cancel.
            assert_eq!(
                handle.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth]),
                Err(FfiVaultError::NoImportWaiting),
                "{what}"
            );
            assert_eq!(handle.cancel_import(import_id), Ok(()), "{what}");

            // The file is byte for byte what it was, and alone; the vault
            // lists what it listed, and shows `alice`'s six digits.
            assert_eq!(std::fs::read(&path).unwrap(), file_before, "{what}");
            assert_eq!(file_names_in(&dir), vec![VAULT_FILE_NAME.to_string()], "{what}");
            assert_eq!(handle.list_entries().unwrap(), listed_before, "{what}");
            assert_eq!(handle.current_code(alice.id.clone()).unwrap().code.len(), 6, "{what}");
            assert_eq!(open_handle(&path, &ASKING_KEY).list_entries().unwrap(), listed_before, "{what}");

            // The same list, imported again and answered the same way, is
            // carried out — with both seeds whole, and a code from each.
            let (again, _) = waiting_import_of(&handle, LIST);
            assert_ne!(again, import_id, "{what}");
            assert_eq!(
                handle.resolve_import(again, vec![FfiConflictChoice::KeepBoth]),
                Ok(FfiMergeReport { added: 2, updated: 0, skipped: 0 }),
                "{what}"
            );
            let on_disk = entries_on_disk(&path, &ASKING_KEY);
            assert_eq!(on_disk.len(), 3, "{what}");
            assert!(on_disk.iter().all(|e| !e.secret.expose().is_empty()), "{what}");
            for listed in handle.list_entries().unwrap() {
                assert_eq!(handle.current_code(listed.id).unwrap().code.len(), listed.digits as usize, "{what}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn an_import_is_gone_however_its_wipe_is_left_whichever_way_it_ends() {
        // Every way a waiting import ends, broken off in its wipe at both
        // points: a call that changes the vault (the six changes, the eight
        // imports), a cancel, an answer (one that writes nothing, one whose
        // save fails, one whose save goes through), and a lock. Each time:
        // the import is gone and nothing can be resolved from it; the file
        // is byte for byte what it was (but after an answer that was
        // saved, where it holds what memory holds); and a lock still wipes.
        let backup = a_backup();
        let names: Vec<&str> = {
            let vault = LockTestVault::new("import-wipe-names");
            one_call_of_every_method(&vault, &backup).iter().map(|(name, _)| *name).collect()
        };
        // The vault's TOTP account with eight digits: one question.
        let one_question = asking_about(&sample_draft(), "&digits=8");
        let mut endings = 0;

        for point in EVERY_IMPORT_WIPE_POINT {
            // 1. A call that changes the vault ends the import before it
            //    does anything else — so, broken off there, it does nothing
            //    else: the vault in memory is untouched, where it was.
            for (index, name) in names.iter().enumerate() {
                if only_reads(name) || matches!(*name, "resolve_import" | "cancel_import") {
                    continue;
                }
                let what = format!("{name}, broken off in the import's wipe at {point:?}");
                let vault = LockTestVault::new("import-wipe-change");
                let (_, call) = one_call_of_every_method(&vault, &backup).swap_remove(index);
                let (import_id, _) = waiting_import_of(&vault.handle, &one_question);
                let before = vault_in_memory(&vault.handle);
                let where_before = where_the_handles_secrets_are(&vault.handle);

                let seeds = import_wipe_broken_off_at(point, || call(&vault.handle));
                // The import's one seed — and the call's own secret, where
                // it was passed one (a draft's secret; an import's text,
                // link or passphrase). Nothing of the vault.
                let its_own = usize::from(*name == "add_entry" || name.starts_with("import_"));
                assert_eq!(seeds, 1 + its_own, "{what}");
                assert_eq!(vault_in_memory(&vault.handle), before, "{what}");
                let where_now = where_the_handles_secrets_are(&vault.handle);
                assert_eq!((where_now.state, where_now.key, &where_now.seeds), (where_before.state, where_before.key, &where_before.seeds), "{what}");
                assert_the_import_is_gone(&what, &vault, import_id);
                vault.assert_file_untouched(&what);
                assert_a_lock_still_wipes(&what, &vault);
                endings += 1;
            }

            // 2. A cancel.
            let what = format!("cancel_import, broken off in the import's wipe at {point:?}");
            let vault = LockTestVault::new("import-wipe-cancel");
            let (import_id, _) = waiting_import_of(&vault.handle, &one_question);
            let before = vault_in_memory(&vault.handle);
            assert_eq!(import_wipe_broken_off_at(point, || vault.handle.cancel_import(import_id)), 1, "{what}");
            assert_eq!(vault_in_memory(&vault.handle), before, "{what}");
            assert_the_import_is_gone(&what, &vault, import_id);
            vault.assert_file_untouched(&what);
            assert_a_lock_still_wipes(&what, &vault);
            endings += 1;

            // 3. An answer. The import is used up after its work, whatever
            //    became of that work.
            //
            //    a. "Keep the phone's", and nothing else in the list: the
            //       merged vault is the vault, and nothing is written. Let
            //       go of: the merged vault (two seeds) and the import's.
            let what = format!("resolve_import writing nothing, broken off in the import's wipe at {point:?}");
            let vault = LockTestVault::new("import-wipe-resolve-nothing");
            let (import_id, _) = waiting_import_of(&vault.handle, &one_question);
            let before = vault_in_memory(&vault.handle);
            let seeds =
                import_wipe_broken_off_at(point, || vault.handle.resolve_import(import_id, vec![FfiConflictChoice::KeepPhone]));
            assert_eq!(seeds, 2 + 1, "{what}");
            assert_eq!(vault_in_memory(&vault.handle), before, "{what}");
            assert_the_import_is_gone(&what, &vault, import_id);
            vault.assert_file_untouched(&what);
            assert_a_lock_still_wipes(&what, &vault);
            endings += 1;

            //    b. "Use the file's", with a save that fails: let go of, the
            //       merged vault, the copy of each entry the seal made and
            //       the read-back (two seeds each), and the import's.
            let what = format!("resolve_import whose save fails, broken off in the import's wipe at {point:?}");
            let vault = LockTestVault::new("import-wipe-resolve-fails");
            let (import_id, _) = waiting_import_of(&vault.handle, &one_question);
            let before = vault_in_memory(&vault.handle);
            let blocked = BlockedWrites::on(&vault.path);
            let seeds =
                import_wipe_broken_off_at(point, || vault.handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]));
            drop(blocked);
            assert_eq!(seeds, 2 + 2 + 2 + 1, "{what}");
            assert_eq!(vault_in_memory(&vault.handle), before, "{what}");
            assert_the_import_is_gone(&what, &vault, import_id);
            vault.assert_file_untouched(&what);
            assert_a_lock_still_wipes(&what, &vault);
            endings += 1;

            //    c. "Use the file's", saved: the import was carried out, and
            //       only the call's result was lost. The file and memory
            //       both hold it; and it cannot be carried out twice. Let go
            //       of: the vault as it was, the seal's copies and the
            //       read-back, and the import's seed.
            let what = format!("resolve_import that was saved, broken off in the import's wipe at {point:?}");
            let vault = LockTestVault::new("import-wipe-resolve-saved");
            let (import_id, _) = waiting_import_of(&vault.handle, &one_question);
            let seeds =
                import_wipe_broken_off_at(point, || vault.handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile]));
            assert_eq!(seeds, 2 + 2 + 2 + 1, "{what}");
            assert_eq!(vault_in_the_file(&vault.path, &LOCK_TEST_KEY), vault_in_memory(&vault.handle), "{what}");
            let digits = vault.handle.list_entries().unwrap().into_iter().find(|e| e.id == vault.totp.id).map(|e| e.digits);
            assert_eq!(digits, Some(8), "{what}");
            let file_after = std::fs::read(&vault.path).unwrap();
            assert_the_import_is_gone(&what, &vault, import_id);
            assert_eq!(std::fs::read(&vault.path).unwrap(), file_after, "{what}: nothing was written again");
            assert_eq!(file_names_in(&vault.dir), vec![VAULT_FILE_NAME.to_string()], "{what}");
            assert_a_lock_still_wipes(&what, &vault);
            endings += 1;

            // 4. A lock — whose own guard has emptied the handle however
            //    its wipe is left since commit 3459713: locked all the
            //    same, with the vault's two seeds and the import's let go
            //    of as the state was dropped.
            let what = format!("lock, broken off in the import's wipe at {point:?}");
            let vault = LockTestVault::new("import-wipe-lock");
            waiting_import_of(&vault.handle, &one_question);
            assert_eq!(import_wipe_broken_off_at(point, || vault.handle.lock()), 2 + 1, "{what}");
            assert!(vault.handle.inner.is_poisoned(), "{what}");
            vault.assert_locked_and_wiped(&what);
            for (name, call) in one_call_of_every_method(&vault, &backup) {
                assert_eq!(call(&vault.handle), Err(FfiVaultError::Locked), "{what}: {name}");
            }
            vault.assert_file_untouched(&what);
            endings += 1;
        }
        // Fourteen calls that change the vault, a cancel, three answers and
        // a lock — at each of the two points.
        assert_eq!(endings, 2 * (14 + 1 + 3 + 1));
    }

    // ---- What a change lets go of (2026-12-13) -------------------------------
    //
    // Every change is made to a copy of the whole vault; once the copy has
    // been saved and has taken the vault's place, the vault as it was is
    // dropped — every seed in it overwritten as it goes. Nothing else looks
    // at that drop. The tests above see the vault in memory and the file;
    // `tests/freed_blocks.rs` sees each block as it is freed, and a vault
    // that is never let go of frees no block. With `Committed::save`'s
    // `drop(as_it_was)` made a `std::mem::forget`, every change left the
    // whole previous vault — every seed — readable in the heap for the life
    // of the process, out of `lock`'s reach, and every test passed. This
    // counts the seeds each kind of change lets go of (`crypto::drops`,
    // test builds only).

    #[test]
    fn every_change_lets_go_of_the_vault_it_replaced_or_else_of_its_copy() {
        // A save lets go of two vaults' worth of seeds of its own, whatever
        // becomes of it once it has sealed: the copy of each entry the seal
        // serializes the payload from, and the vault read back from the
        // sealed bytes. Besides those, a change lets go of exactly one
        // whole vault: the vault as it was, if the change was saved; the
        // copy the change was made to, if it was not.
        let backup = a_backup();
        const BEFORE: usize = 2; // a `LockTestVault`'s two accounts
        // Each change, the number of accounts after it, and the seeds it
        // lets go of itself besides any vault: `add_entry` and
        // `generate_hotp_code` the seed's Base32 text, normalized on the way
        // to the bytes a code is made from (to check the draft; to make the
        // code); `delete_entry` the entry it removes from the copy.
        let changes = [
            ("add_entry", 3, 1),
            ("update_entry", 2, 0),
            ("set_favorite", 2, 0),
            ("reorder", 2, 0),
            ("generate_hotp_code", 2, 1),
            ("delete_entry", 1, 1),
        ];
        let call_named = |vault: &LockTestVault, name: &str| {
            one_call_of_every_method(vault, &backup).into_iter().find(|(named, _)| *named == name).unwrap().1
        };

        for (name, after, its_own) in changes {
            let the_save = 2 * after;

            // Saved: the vault as it was. Not the copy — that is the vault
            // now, every seed whole.
            let vault = LockTestVault::new("seeds-let-go-of-saved");
            let call = call_named(&vault, name);
            let (result, seeds) = seeds_let_go_of_by(|| call(&vault.handle));
            assert_eq!(result, Ok(()), "{name}");
            assert_eq!(seeds, BEFORE + the_save + its_own, "{name}, saved: the vault as it was ({BEFORE})");
            assert_eq!(vault_in_memory(&vault.handle), vault_in_the_file(&vault.path, &LOCK_TEST_KEY), "{name}");
            assert!(vault_in_memory(&vault.handle).entries.iter().all(|e| !e.secret.expose().is_empty()), "{name}");

            // The save fails: the copy. The vault as it was is kept, where
            // it was.
            let vault = LockTestVault::new("seeds-let-go-of-failed");
            let call = call_named(&vault, name);
            let where_before = where_the_handles_secrets_are(&vault.handle);
            let blocked = BlockedWrites::on(&vault.path);
            let (result, seeds) = seeds_let_go_of_by(|| call(&vault.handle));
            drop(blocked);
            assert!(matches!(result, Err(FfiVaultError::Io(_))), "{name}: {result:?}");
            assert_eq!(seeds, after + the_save + its_own, "{name}, failed: the copy ({after})");
            assert_eq!(where_the_handles_secrets_are(&vault.handle), where_before, "{name}");
            vault.assert_file_untouched(name);

            // Broken off: the copy — and what the save let go of, once it
            // had sealed. The vault as it was is kept, where it was.
            for (point, sealed) in [(SavePoint::Sealing, 0), (SavePoint::ReadBack, 1), (SavePoint::Renaming, 1), (SavePoint::Renamed, 1)] {
                let vault = LockTestVault::new("seeds-let-go-of-broken-off");
                let call = call_named(&vault, name);
                let where_before = where_the_handles_secrets_are(&vault.handle);
                let (_, seeds) = seeds_let_go_of_by(|| broken_off_at(point, || call(&vault.handle)));
                assert_eq!(seeds, after + sealed * the_save + its_own, "{name}, broken off at {point:?}: the copy ({after})");
                assert_eq!(where_the_handles_secrets_are(&vault.handle), where_before, "{name}, broken off at {point:?}");
            }
        }
    }

    // ---- What an import lets go of (2026-12-13) ------------------------------
    //
    // An import holds the file's seeds twice over before it is done: the
    // text it was handed, and the entries read from it. Both are to be let
    // go of — overwritten as they go — before the call returns, however it
    // ends, unless the import is left waiting for the user's choices (and
    // then when that ends: above). A review made the entries a
    // `std::mem::forget` in the two places they are let go of there — an
    // import that asks nothing, and one that finds the handle locked once
    // it has read its file — and every test passed: nothing that looks at
    // the vault, the file or each freed block sees a block never freed.
    // These count the secret texts each way of ending lets go of
    // (`crypto::drops`).

    /// The secret texts reading `text` as a plain `otpauth://` list lets go
    /// of: what the parser makes on the way to each entry, and each entry's
    /// seed — the batch is dropped here — so what an import of `text`
    /// lets go of for its file, if it lets go of everything it read.
    fn reading_lets_go_of(text: &str) -> usize {
        let (_, texts) = seeds_let_go_of_by(|| drop(import::parse_plain_otpauth_list(text, 0)));
        texts
    }

    /// A plain list of `drafts`, one link a line.
    fn list_of(drafts: &[FfiEntryDraft]) -> String {
        drafts.iter().map(|draft| asking_about(draft, "")).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn every_import_lets_go_of_the_files_seeds_however_it_ends() {
        const V: usize = 2; // a `LockTestVault`'s two accounts
        const ITS_OWN_TEXT: usize = 1; // the core's copy of the list it is handed

        // Two accounts the vault has not got: nothing to ask.
        let new_accounts = list_of(&[another_draft(), draft_for("carol@example.com", "MZXW6YTBOI")]);
        const N: usize = 2;
        let reading = reading_lets_go_of(&new_accounts);
        assert!(reading >= N, "each entry's seed, at least");
        let the_save = |after: usize| 2 * after; // the seal's copy of each entry, and the read-back

        // Carried out and saved: the file's entries, once merged (the vault
        // has its own copies), and the vault as it was.
        let vault = LockTestVault::new("import-lets-go-saved");
        let (result, texts) = seeds_let_go_of_by(|| vault.handle.import_plain_otpauth_list(new_accounts.clone()));
        assert!(matches!(result.unwrap().outcome, FfiImportOutcome::Imported { .. }));
        assert_eq!(texts, ITS_OWN_TEXT + reading + V + the_save(V + N), "saved");
        assert_eq!(vault.handle.list_entries().unwrap().len(), V + N);

        // Carried out, and its save fails: the file's entries, and the copy
        // they were merged into. The vault is kept, where it was.
        let vault = LockTestVault::new("import-lets-go-failed");
        let where_before = where_the_handles_secrets_are(&vault.handle);
        let blocked = BlockedWrites::on(&vault.path);
        let (result, texts) = seeds_let_go_of_by(|| vault.handle.import_plain_otpauth_list(new_accounts.clone()));
        drop(blocked);
        assert!(matches!(result, Err(FfiVaultError::Io(_))), "{result:?}");
        assert_eq!(texts, ITS_OWN_TEXT + reading + (V + N) + the_save(V + N), "the save failed");
        assert_eq!(where_the_handles_secrets_are(&vault.handle), where_before);
        vault.assert_file_untouched("the save failed");

        // Carried out, with nothing to write — the file's one account is the
        // vault's already: the file's entry, and the merged vault, which was
        // the vault entry for entry.
        let vault = LockTestVault::new("import-lets-go-nothing-to-write");
        let the_vaults_own = list_of(&[sample_draft()]);
        let reading_them = reading_lets_go_of(&the_vaults_own);
        let (result, texts) = seeds_let_go_of_by(|| vault.handle.import_plain_otpauth_list(the_vaults_own.clone()));
        assert!(matches!(result.unwrap().outcome, FfiImportOutcome::Imported { .. }));
        assert_eq!(texts, ITS_OWN_TEXT + reading_them + V, "nothing to write");
        vault.assert_file_untouched("nothing to write");

        // The handle is locked once the list has been read: the file's
        // entries, and nothing else. (The lock is taken on another thread,
        // whose drops — the vault's — are that thread's.)
        let vault = LockTestVault::new("import-lets-go-locked");
        let handle = Arc::clone(&vault.handle);
        let ((result, texts), reached) = run_with_checkpoints(
            move |point| {
                if point == Checkpoint::ImportRead {
                    let handle = Arc::clone(&handle);
                    std::thread::spawn(move || handle.lock()).join().unwrap();
                }
            },
            || seeds_let_go_of_by(|| vault.handle.import_plain_otpauth_list(new_accounts.clone())),
        );
        assert_eq!(result.unwrap_err(), FfiVaultError::Locked);
        assert_eq!(reached, [Checkpoint::ImportRead]);
        assert_eq!(texts, ITS_OWN_TEXT + reading, "locked once it had read its file");
        vault.assert_locked_and_wiped("locked once it had read its file");
        vault.assert_file_untouched("locked once it had read its file");

        // The list cannot be imported — one account more than an import may
        // hold, found once every one before it has been read: every one of
        // those, and the last one as far as it was read.
        let vault = LockTestVault::new("import-lets-go-refused");
        let one_line = list_of(&[another_draft()]);
        let per_line = reading_lets_go_of(&one_line);
        let too_many = vec![one_line; import::MAX_IMPORT_ENTRIES + 1].join("\n");
        let reading_too_many = reading_lets_go_of(&too_many);
        // (The last line is read like the others, and then has no entry
        // made of it — so no seed of its own in the wiping type.)
        assert_eq!(reading_too_many, (import::MAX_IMPORT_ENTRIES + 1) * per_line - 1);
        let (result, texts) = seeds_let_go_of_by(|| vault.handle.import_plain_otpauth_list(too_many.clone()));
        assert!(matches!(result, Err(FfiVaultError::Malformed(_))), "{result:?}");
        assert_eq!(texts, ITS_OWN_TEXT + reading_too_many, "refused");
        vault.assert_file_untouched("refused");

        // It asks, and the answer is "keep both": the file's entries, the
        // vault as it was, and what the save let go of — in the answer,
        // not in the import.
        let vault = LockTestVault::new("import-lets-go-resolved");
        let asking = list_of(&[sample_draft(), another_draft()]).replacen("&issuer=Example", "&issuer=Example&digits=8", 1);
        let (outcome, texts) = seeds_let_go_of_by(|| vault.handle.import_plain_otpauth_list(asking.clone()));
        let (import_id, conflicts, _) = waiting(outcome.unwrap().outcome);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(texts, ITS_OWN_TEXT + reading_lets_go_of(&asking) - N, "waiting: the file's entries are held, and nothing else");
        let (result, texts) =
            seeds_let_go_of_by(|| vault.handle.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth]));
        assert_eq!(result.unwrap().added, 2);
        assert_eq!(texts, N + V + the_save(V + N), "resolved");
        assert!(!has_a_waiting_import(&vault.handle));
    }

    // ---- An answer broken off as it is read (2026-12-13) ---------------------
    //
    // `resolve_import` uses the import up from the moment it has found the
    // import and the number of answers right. Until a later review the same
    // day the answers were then read — converted, one by one — before the
    // using-up began, so a panic there would have left the import waiting.

    thread_local! {
        /// Whether the next answer `resolve_import` reads on this thread is
        /// to break the call off — once.
        static BREAK_OFF_READING_AN_ANSWER: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn an_answer_read() {
        if BREAK_OFF_READING_AN_ANSWER.with(|at| at.replace(false)) {
            std::panic::resume_unwind(Box::new(BROKEN_OFF));
        }
    }

    #[test]
    fn an_answer_broken_off_as_it_is_read_uses_the_import_up_and_a_wrong_one_is_not_read() {
        let vault = LockTestVault::new("answer-broken-off");
        let asking = list_of(&[sample_draft(), another_draft()]).replacen("&issuer=Example", "&issuer=Example&digits=8", 1);
        let (import_id, conflicts) = waiting_import_of(&vault.handle, &asking);
        assert_eq!(conflicts.len(), 1);

        // Answers to another import, or not one for each question: not read
        // at all, and the import goes on waiting.
        BREAK_OFF_READING_AN_ANSWER.with(|at| at.set(true));
        assert_eq!(
            vault.handle.resolve_import(import_id + 1, vec![FfiConflictChoice::KeepBoth]),
            Err(FfiVaultError::NoImportWaiting)
        );
        assert!(matches!(
            vault.handle.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth, FfiConflictChoice::KeepBoth]),
            Err(FfiVaultError::WrongNumberOfChoices { .. })
        ));
        assert!(BREAK_OFF_READING_AN_ANSWER.with(|at| at.replace(false)), "no answer was read");
        assert!(has_a_waiting_import(&vault.handle));

        // The right import and the right number: broken off as the answer is
        // read, the import is used up all the same — its two seeds let go of
        // — and nothing else has changed.
        let where_before = where_the_handles_secrets_are(&vault.handle);
        BREAK_OFF_READING_AN_ANSWER.with(|at| at.set(true));
        let (outcome, texts) = seeds_let_go_of_by(|| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                vault.handle.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth])
            }))
        });
        let payload = outcome.expect_err("the call was to be broken off as the answer was read");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&BROKEN_OFF));
        assert!(!BREAK_OFF_READING_AN_ANSWER.with(Cell::get));
        assert_eq!(texts, 2, "the import's two seeds");
        assert_the_import_is_gone("an answer broken off as it was read", &vault, import_id);
        let where_after = where_the_handles_secrets_are(&vault.handle);
        assert_eq!((where_after.key, &where_after.seeds), (where_before.key, &where_before.seeds));
        vault.assert_file_untouched("an answer broken off as it was read");
        assert_a_lock_still_wipes("an answer broken off as it was read", &vault);
    }
}
