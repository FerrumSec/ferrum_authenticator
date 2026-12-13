//! Export/import result types shared by every `VaultHandle` import method
//! (FR-EX-1, FR-IM-1 through FR-IM-5), plus the passphrase-strength
//! heuristic a shell shows while the user is typing an export passphrase.
//!
//! Every type here is a plain data record — the actual untrusted-input
//! parsing happens in `uri`/`import`, and the actual cryptography happens
//! in `crypto`/`vault`; this module only shapes their results for the
//! UniFFI boundary (invariant I3).
//!
//! # An import is done, or it is waiting — never both
//!
//! Every `import_*` method's result holds an [`FfiImportOutcome`], which
//! has two cases and nothing in common between them. An import that has
//! happened carries an [`FfiMergeReport`] — the counts a result screen
//! shows. An import that found entries the vault already has — the same
//! entry, by its `id`, or the same account under another — where the
//! file's offers something the vault's has not got, has changed
//! nothing; it carries the questions
//! ([`FfiImportConflict`]) and an [`FfiImportForecast`], which is a
//! different type on purpose: there is no report to show for an import that
//! has not been carried out, and a forecast cannot be handed to code that
//! shows one.
//!
//! **No seed is in any of these records.** A conflict names an account by
//! what the app already shows of it — its issuer and account name, how its
//! codes are made, the file's note — never by its seed. That does not make
//! a conflict something to log: the names and the note are the user's own
//! data, and a note is where people keep recovery codes. They are for the
//! screen and nowhere else.

use crate::entry::{FfiAlgorithm, FfiOtpType};

/// What an import did (`FORMAT.md` §6 rule 5): the counts an import's
/// result screen shows. It exists only for an import that has been carried
/// out — and saved, if it changed anything in the vault — inside
/// [`FfiImportOutcome::Imported`], or returned by
/// `VaultHandle::resolve_import`.
///
/// It counts the entries the import could use. The lines and records it
/// could not — a bad line, a record of a kind this app does not read, an
/// entry of a `.ferrumvault` file no code could come from — are not in
/// these numbers: they are the rows beside it (`bad_lines`, `skipped`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, uniffi::Record)]
pub struct FfiMergeReport {
    /// Accounts that are new in the vault: ones it did not have, ones that
    /// had been deleted here and came back, and ones kept beside the
    /// phone's own by the user's choice.
    pub added: u32,
    /// Accounts of the vault that were edited from the file **by the
    /// user's choice** (`UseFile`). An import changes an entry the phone
    /// already has in no other way: this is never more than the number of
    /// questions that were asked, and 0 for an import that asked nothing.
    pub updated: u32,
    /// Entries of the file that were read and not imported. Three of the
    /// four reasons are that the vault has them: the same entry (by its
    /// `id`), with nothing the phone's has not got; the same account, with
    /// nothing the phone's entry has not got; or the phone's kept by the
    /// user's choice.
    ///
    /// The fourth is about the file alone: **an older copy of an entry the
    /// file holds more than once — under one `id`, with one secret.** The
    /// newest of them is the one read; the others are counted here, with
    /// no question and no row, whatever else differs between them. Entries
    /// under one `id` with *different* secrets are different accounts and
    /// are never counted here for that: every one of them is read, and of
    /// those that come in at most one keeps the `id` — the others get a
    /// new one (`FORMAT.md` §6; until 2026-12-13 only the newest entry
    /// under an `id` was read at all). No file this app writes holds an
    /// `id` twice, and no importer of another app's format produces one.
    pub skipped: u32,
}

impl From<vault::MergeReport> for FfiMergeReport {
    fn from(r: vault::MergeReport) -> Self {
        FfiMergeReport {
            added: r.added as u32,
            updated: r.updated as u32,
            skipped: r.skipped as u32,
        }
    }
}

/// What an import that is waiting for the user's choices will do **with the
/// entries it has no question about**, whatever is chosen. Not a report:
/// nothing has been imported yet. The accounts asked about are not in these
/// numbers — each of them is added, updated or skipped according to its
/// choice, and `VaultHandle::resolve_import` returns the [`FfiMergeReport`]
/// for the whole import.
///
/// There is no "to update" in it: an import changes an entry the phone
/// already has only by an answer, so without the answers none will be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, uniffi::Record)]
pub struct FfiImportForecast {
    pub to_add: u32,
    pub to_skip: u32,
}

impl From<vault::ImportForecast> for FfiImportForecast {
    fn from(forecast: vault::ImportForecast) -> Self {
        FfiImportForecast { to_add: forecast.added as u32, to_skip: forecast.skipped as u32 }
    }
}

/// One of the things in which the file's entry can offer something the
/// phone's has not got — every row an import's list of questions can show
/// under an account's name, and everything `FfiConflictChoice::UseFile`
/// can change. Worked out in the core ([`FfiImportConflict::differs`]); a
/// shell shows the rows it is given and never compares the two sides
/// itself — the comparison is not "different", and a shell that made its
/// own would show rows nothing will be done about.
///
/// In the order `differs` uses: the names, then how the codes are made,
/// then the note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiConflictField {
    /// The issuer — named **only when the file's entry has one** (not
    /// absent, not empty) **that is not the phone's**. Only ever named
    /// where the two are copies of one entry (the same `id`): between two
    /// entries of one account the names are the same by definition.
    Issuer,
    /// The account name — named **only when the file's entry has one**
    /// (not empty) **that is not the phone's**. Likewise only between two
    /// copies of one entry.
    Account,
    /// One is a TOTP entry and the other an HOTP entry. (Then `Period` and
    /// `Counter` are named too: one side has a period and no counter, the
    /// other a counter and no period.)
    OtpType,
    Algorithm,
    Digits,
    /// The period of a TOTP entry, where an entry that gives none has 30
    /// seconds.
    Period,
    /// The counter of an HOTP entry, where an entry that gives none is at
    /// 0 — named **only when the file's is ahead of the phone's**. A
    /// counter in the file that is behind is not a difference: nothing
    /// offers to wind a counter back.
    Counter,
    /// The note — named **only when the file's entry has a note** (not
    /// absent, not empty) **that is not the phone's**. A file that says
    /// nothing about the note does not differ in the note.
    Note,
}

impl From<vault::Setting> for FfiConflictField {
    fn from(setting: vault::Setting) -> Self {
        match setting {
            vault::Setting::Issuer => FfiConflictField::Issuer,
            vault::Setting::Account => FfiConflictField::Account,
            vault::Setting::Type => FfiConflictField::OtpType,
            vault::Setting::Algorithm => FfiConflictField::Algorithm,
            vault::Setting::Digits => FfiConflictField::Digits,
            vault::Setting::Period => FfiConflictField::Period,
            vault::Setting::Counter => FfiConflictField::Counter,
            vault::Setting::Note => FfiConflictField::Note,
        }
    }
}

/// How one side of an [`FfiImportConflict`] makes its codes, as the app
/// reads the entry — ready to be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiConflictSettings {
    pub otp_type: FfiOtpType,
    pub algorithm: FfiAlgorithm,
    pub digits: u32,
    /// For a TOTP entry, its period in seconds — 30 if the entry gives
    /// none. `None` for an HOTP entry.
    pub period_secs: Option<u64>,
    /// For an HOTP entry, its counter — 0 if the entry gives none. `None`
    /// for a TOTP entry.
    pub counter: Option<u64>,
}

impl From<vault::CodeSettings> for FfiConflictSettings {
    fn from(settings: vault::CodeSettings) -> Self {
        FfiConflictSettings {
            otp_type: settings.entry_type.into(),
            algorithm: settings.algorithm.into(),
            digits: settings.digits,
            period_secs: settings.period,
            counter: settings.counter,
        }
    }
}

/// One question of an import: an entry of the file that the vault already
/// has, where the file's offers something the phone's has not got. The
/// user says which to keep ([`FfiConflictChoice`]).
///
/// The two are a pair in one of two ways, and a question looks the same
/// for both:
///
/// - **the same entry** — the file's has the `id` (and the secret) of the
///   phone's: a backup of this vault, or of a vault this one was restored
///   from. Then the names can differ too, and `differs` says so;
/// - **the same account** — the same secret, issuer and account name —
///   under another `id`: any other file.
///
/// **Show the rows in `differs`, and no others.** They are exactly what
/// `UseFile` would change on the phone's entry.
///
/// **No seed is in it.** But it is not something to log: `issuer`,
/// `account` and `file_note` are the user's own data — the names of their
/// accounts, and a note, which is where people keep recovery codes. Show
/// them on the screen that asks; never write them to a log, a crash
/// report or anywhere else, in a debug build or a release one. (In Rust,
/// `{:?}` of this record prints all three.)
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiImportConflict {
    /// The `id` of the vault's entry — the one `list_entries` returns it
    /// under. Several conflicts of one import may name the same entry: the
    /// file then holds that account more than once.
    pub entry_id: String,
    /// The issuer and the account name **of the file's entry**. Raw text,
    /// to be shown as text.
    ///
    /// **They are not a title for the question: title it with the phone's
    /// entry**, the one `list_entries` returns under `entry_id`. Where the
    /// pair was found by its account (under another `id`) the two have the
    /// same names. Where it was found by its `id` they need not. `differs`
    /// names `Issuer` or `Account` where the file's entry has a name that
    /// is not the phone's, and the row then shows the phone's — from that
    /// listed entry, as its note is — beside this one. A name the file's
    /// entry does not have (absent, or empty) is never named in `differs`
    /// and is not taken: so these two can be blank for an entry that has
    /// names on the phone.
    pub issuer: Option<String>,
    pub account: String,
    /// The settings of the entry on the phone.
    pub on_phone: FfiConflictSettings,
    /// The settings of the entry in the file — all of them, as the file
    /// has them, for the values to show in the rows `differs` names. A
    /// value here that is not in `differs` is not on offer, even where it
    /// is not the phone's: a counter in the file that is behind the
    /// phone's is here as it is, and `Counter` is not in `differs`.
    pub in_file: FfiConflictSettings,
    /// What the file's entry offers that the phone's has not got: the rows
    /// to show, and exactly what `UseFile` changes. Never empty — an entry
    /// of the file that offers nothing is skipped without a question.
    pub differs: Vec<FfiConflictField>,
    /// The note of the entry in the file — present **exactly when
    /// `differs` names `Note`**, which is when `UseFile` would put it in
    /// the place of the phone's. `None` otherwise, also where the file's
    /// entry has a note that is the phone's own. The phone's note is not
    /// repeated here; it is on the entry `list_entries` returns under
    /// `entry_id`.
    pub file_note: Option<String>,
}

/// What the user chose for one [`FfiImportConflict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiConflictChoice {
    /// Keep the phone's: the file's entry is not imported. Counted as
    /// skipped.
    KeepPhone,
    /// Use the file's: the phone's entry is **edited** — it takes from the
    /// file's entry exactly what the conflict's `differs` names, and is
    /// marked as changed now. Counted as updated.
    ///
    /// Nothing else of the phone's entry changes: its `id`, its secret,
    /// its favourite mark, its place in the list, the date it was added
    /// and anything a later version stored on it stay; so do its names
    /// and its note where the file has none, and its counter where the
    /// file's is not ahead. Nothing
    /// else of the file's entry is taken (someone who wants the file's
    /// entry whole chooses `KeepBoth`). Nothing is deleted and no `id` goes
    /// away.
    ///
    /// If this is chosen for more than one entry of the file against the
    /// same phone entry (several conflicts with one `entry_id`), the first
    /// edits it and each later one is **added beside it** instead — exactly
    /// what `KeepBoth` does, counted as added: what the first was used for
    /// is not undone by the second.
    UseFile,
    /// Keep both: the phone's stays as it is and the file's entry is added
    /// beside it, whole. Counted as added.
    ///
    /// Where the two are copies of one entry (the same `id`), the file's
    /// comes in **under a new `id`**: from then on they are two separate
    /// accounts, and the one that came in has nothing to do with the
    /// entry it shared an `id` with. Importing the same file again asks
    /// nothing about it. (So does a file's entry whose `id` is not its own
    /// to come in under — it is that of *another* entry of the phone, with
    /// another secret, or the file itself holds that `id` for another
    /// account before it: it was asked about by its account.)
    KeepBoth,
}

impl From<FfiConflictChoice> for vault::ConflictChoice {
    fn from(choice: FfiConflictChoice) -> Self {
        match choice {
            FfiConflictChoice::KeepPhone => vault::ConflictChoice::KeepExisting,
            FfiConflictChoice::UseFile => vault::ConflictChoice::UseIncoming,
            FfiConflictChoice::KeepBoth => vault::ConflictChoice::KeepBoth,
        }
    }
}

/// How an `import_*` call ended: the import is done, or it is waiting for
/// the user. There is nothing in between, and a waiting import has changed
/// nothing — not the vault in memory and not the file.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiImportOutcome {
    /// The import has been carried out: merged into the vault, and saved
    /// if that changed anything (an import that leaves the vault exactly
    /// as it was writes nothing). `report` is what it did.
    Imported { report: FfiMergeReport },
    /// The file holds entries the vault already has — by their `id`, or
    /// as the same account under another — with something the vault's
    /// have not got, and **nothing has been imported**: the
    /// import is held in the handle
    /// until `VaultHandle::resolve_import` is given one choice for each of
    /// `conflicts`, or `VaultHandle::cancel_import` drops it.
    NeedsChoices {
        /// Names this import to `resolve_import` and `cancel_import`. No
        /// two imports in one run of the app have the same one, and it
        /// means nothing in another run: send it back with the answers to
        /// the `conflicts` it came with, and never keep it across a
        /// restart of the app. (Each run starts counting at a random
        /// point, so a number from an earlier run does not name an import
        /// here short of a coincidence — but it is not one to send.)
        /// Always below 2⁶³.
        import_id: u64,
        /// The accounts to ask about, in the file's order. Never empty.
        conflicts: Vec<FfiImportConflict>,
        /// What the import will do with every other entry of the file.
        rest: FfiImportForecast,
    },
}

/// One line from a plain `otpauth://` list (FR-IM-3) that failed to parse,
/// with enough context for a result screen to show *why* — not just that
/// it failed. Mirrors `import::BadLine`.
///
/// Deliberately carries no copy of the line's own text: see `BadLine`'s doc
/// comment in `import::plain_list` for why a "bad" line can still contain a
/// live, valid secret, and why that means this type must never surface one
/// (invariant I2) — not even as an unused field a future screen might
/// render without realizing what it's showing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBadLine {
    pub line_number: u32,
    pub reason: String,
}

impl From<import::BadLine> for FfiBadLine {
    fn from(b: import::BadLine) -> Self {
        FfiBadLine {
            line_number: b.line_number as u32,
            reason: b.reason,
        }
    }
}

/// The result of importing a plain `otpauth://` list (FR-IM-3): what became
/// of the good lines — imported, or waiting for the user's choices — plus
/// every bad line and why. The bad lines are the same either way: they were
/// found when the list was read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPlainListImportResult {
    pub outcome: FfiImportOutcome,
    pub bad_lines: Vec<FfiBadLine>,
}

/// One record (an entry, a credential, a service) from a CXF/Aegis/2FAS/
/// Proton Authenticator import that didn't become an entry, with enough
/// context for a result screen to show why. Mirrors `import::ImportWarning`
/// — deliberately never carries the record's own secret (see that type's
/// doc comment for why a seemingly-"bad" record can still contain one).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiImportWarning {
    pub context: String,
    pub reason: String,
}

impl From<import::ImportWarning> for FfiImportWarning {
    fn from(w: import::ImportWarning) -> Self {
        FfiImportWarning { context: w.context, reason: w.reason }
    }
}

/// The result of importing a CXF 1.0, Aegis, 2FAS, or Proton Authenticator
/// export (FR-IM-4, FR-IM-5): what became of the records this build could
/// use — imported, or waiting for the user's choices — how many records
/// this format exposed in total, and every record this build couldn't use
/// (wrong/unsupported type, out-of-range field, missing required field, a
/// text over its length limit), each with a reason. Shared by all four of
/// [`crate::VaultHandle::import_cxf`], [`crate::VaultHandle::import_aegis`],
/// [`crate::VaultHandle::import_twofas`], and
/// [`crate::VaultHandle::import_proton`] — their underlying formats differ,
/// but the shape of "what happened" doesn't, so this is one type rather
/// than four near-identical ones (keeping the `ffi` surface small).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiThirdPartyImportResult {
    pub outcome: FfiImportOutcome,
    pub total: u32,
    pub skipped: Vec<FfiImportWarning>,
}

/// The result of importing a `.ferrumvault` backup (FR-IM-1): what became
/// of the entries that could be accounts here — imported, or waiting for
/// the user's choices — how many live entries the file held, and every one
/// of them that was left out, each with its position in the file, its name
/// and the reason (`FORMAT.md` §6, rules 6 and 7): an entry no code could
/// come from, one with a text over its length limit, or one carrying more
/// than 64 KiB of data this version does not recognise.
///
/// The same shape as [`FfiThirdPartyImportResult`], and to be shown the
/// same way: an entry in `skipped` took no part in the import and is in
/// none of the outcome's counts. `total` is the entries the import used
/// plus `skipped`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFerrumVaultImportResult {
    pub outcome: FfiImportOutcome,
    pub total: u32,
    pub skipped: Vec<FfiImportWarning>,
}

/// The result of importing one Google Authenticator migration QR batch
/// (FR-IM-2): what became of the accounts this build could convert —
/// imported, or waiting for the user's choices — how many of the batch's
/// accounts were left out, and Google's own batch-position fields (when
/// present) so a shell can show "n of m" progress across *separately
/// scanned* QR codes — this crate does not reassemble batches itself; each
/// call is exactly one scanned code.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGoogleMigrationImportResult {
    pub outcome: FfiImportOutcome,
    /// Every account record the code held, usable or not.
    pub total: u32,
    /// How many of `total` were **left out** — for any of these reasons,
    /// which this one number does not tell apart: a type, an algorithm
    /// (MD5, for one) or a digit count this app does not support; no
    /// secret at all; or an issuer, an account name or a secret over its
    /// length limit (255 characters for a name, 640 bytes for a secret).
    /// So it is "could not be imported", not "uses an unsupported
    /// algorithm": word it that way.
    pub unsupported: u32,
    pub batch_size: Option<u32>,
    pub batch_index: Option<u32>,
}

/// The result of a plaintext CXF export (FR-EX-3): the file's bytes, how
/// many entries made it in, and how many HOTP entries were excluded and
/// counted rather than silently dropped (CXF 1.0 has no HOTP credential
/// type — `FORMAT.md` §8). Mirrors `import::CxfExport`.
///
/// **This file is never passphrase-protected** — anyone who opens it can
/// read every secret in it. Requiring re-authentication before calling
/// [`crate::VaultHandle::export_cxf`] and warning the user the resulting
/// file is unprotected are the *shell's* job (FR-EX-3); this type and the
/// method that produces it do not enforce either.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCxfExportResult {
    pub data: Vec<u8>,
    pub exported: u32,
    pub skipped_hotp: u32,
}

// `{:?}` says how long the file is and not what is in it: `data` is every
// exported account's seed, in the clear.
impl std::fmt::Debug for FfiCxfExportResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiCxfExportResult")
            .field("data", &format_args!("<{} bytes redacted>", self.data.len()))
            .field("exported", &self.exported)
            .field("skipped_hotp", &self.skipped_hotp)
            .finish()
    }
}

/// One reason an account keeps the vault from being exported as a
/// `.ferrumvault` backup: this version's own import would leave that
/// account out, and a backup that comes back an account short is not
/// written (`FORMAT.md` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiExportBlockReason {
    /// The issuer is longer than 255 characters. An edit that shortens it
    /// puts this right.
    IssuerTooLong,
    /// The account name is longer than 255 characters. An edit puts this
    /// right.
    AccountTooLong,
    /// The note is longer than 4,096 characters. An edit puts this right.
    NoteTooLong,
    /// The secret is longer than 1,024 Base32 characters (640 bytes). A
    /// secret cannot be edited: the account has to be removed — after
    /// moving it by its QR code or the plain-text export, which carry the
    /// secret as it is.
    SecretTooLong,
    /// The account carries more than 64 KiB of data this version does not
    /// recognise, which only a later version of the app can have stored.
    /// Nothing here can put that right; the version that stored it can
    /// export it.
    TooMuchUnknownData,
}

impl From<vault::ExportBlock> for FfiExportBlockReason {
    fn from(block: vault::ExportBlock) -> Self {
        match block {
            vault::ExportBlock::TextTooLong(vault::TextField::Issuer) => FfiExportBlockReason::IssuerTooLong,
            vault::ExportBlock::TextTooLong(vault::TextField::Account) => FfiExportBlockReason::AccountTooLong,
            vault::ExportBlock::TextTooLong(vault::TextField::Note) => FfiExportBlockReason::NoteTooLong,
            vault::ExportBlock::TextTooLong(vault::TextField::Secret) => FfiExportBlockReason::SecretTooLong,
            vault::ExportBlock::UnknownFieldsTooLarge => FfiExportBlockReason::TooMuchUnknownData,
        }
    }
}

/// An account that keeps the vault from being exported, with every reason
/// it does. See `VaultHandle::entries_blocking_export`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiExportBlocker {
    /// The entry's `id`, as `list_entries` returns it.
    pub entry_id: String,
    /// Why — in the order issuer, account, note, secret, unknown data.
    /// Never empty.
    pub reasons: Vec<FfiExportBlockReason>,
}

/// A coarse, non-cryptographic passphrase-strength bucket for the export
/// passphrase entry screen (FR-EX-1's "strength shown" requirement). This
/// is a UI hint, not a security control — [`VaultHandle::export_to_passphrase`]'s
/// 12-character minimum is the actual enforced floor, independent of
/// whatever this function returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPassphraseStrength {
    /// Shorter than the 12-character export minimum. Always rejected by
    /// `export_to_passphrase`, regardless of character variety.
    TooShort,
    Weak,
    Fair,
    Good,
    Strong,
}

/// Scores `passphrase` for display purposes only (FR-EX-1): length is the
/// dominant factor (a long passphrase of one character class beats a
/// short one mixing several, matching current passphrase-strength
/// guidance), with a bonus per additional character class used
/// (lowercase, uppercase, digit, other/symbol). Deliberately simple — this
/// is explicitly scoped as "not a cryptographic strength meter", just
/// enough for a UI progress bar.
///
/// What is rated is the passphrase as the key is derived from it: in
/// Unicode NFC (`FORMAT.md` §4a), counted in code points. The same visible
/// passphrase therefore gets the same rating — and is "too short" or not —
/// however its accented characters reached the app, and
/// `VaultHandle::export_to_passphrase`'s minimum, which counts the same
/// way, never disagrees with it.
///
/// The core's copy of `passphrase`, and the normalized copy made to rate
/// it, are overwritten before this returns.
#[uniffi::export]
pub fn passphrase_strength(passphrase: String) -> FfiPassphraseStrength {
    // Both wiped when this function returns.
    let typed = crypto::SecretString::new(passphrase);
    let normalized = crypto::normalize_passphrase(typed.expose());
    let passphrase = normalized.expose().as_str();

    let len = passphrase.chars().count();
    if len < crate::vault_handle::MIN_EXPORT_PASSPHRASE_LEN {
        return FfiPassphraseStrength::TooShort;
    }

    let has_lower = passphrase.chars().any(|c| c.is_lowercase());
    let has_upper = passphrase.chars().any(|c| c.is_uppercase());
    let has_digit = passphrase.chars().any(|c| c.is_ascii_digit());
    let has_other = passphrase
        .chars()
        .any(|c| !c.is_alphanumeric() && !c.is_whitespace());
    let classes = [has_lower, has_upper, has_digit, has_other]
        .iter()
        .filter(|b| **b)
        .count();

    // Length bands roughly following common passphrase guidance (a
    // multi-word passphrase in the 20+ character range is "strong" on
    // length alone); extra character classes nudge a band up, capped at
    // `Strong`.
    let base = match len {
        12..=15 => 1, // Weak
        16..=23 => 2, // Fair
        24..=31 => 3, // Good
        _ => 4,       // Strong
    };
    let bonus = if classes >= 3 { 1 } else { 0 };
    let score = (base + bonus).min(4);

    match score {
        1 => FfiPassphraseStrength::Weak,
        2 => FfiPassphraseStrength::Fair,
        3 => FfiPassphraseStrength::Good,
        _ => FfiPassphraseStrength::Strong,
    }
}

// `Ord`/`PartialOrd` are not part of the UniFFI-exported surface (the
// derive above only gives `PartialEq`/`Eq`) — implemented by hand here
// purely so this module's own tests can compare strength bands with `>=`
// rather than matching out an integer rank by hand in each assertion.
impl PartialOrd for FfiPassphraseStrength {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FfiPassphraseStrength {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        fn rank(s: &FfiPassphraseStrength) -> u8 {
            match s {
                FfiPassphraseStrength::TooShort => 0,
                FfiPassphraseStrength::Weak => 1,
                FfiPassphraseStrength::Fair => 2,
                FfiPassphraseStrength::Good => 3,
                FfiPassphraseStrength::Strong => 4,
            }
        }
        rank(self).cmp(&rank(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn too_short_below_the_export_minimum() {
        assert_eq!(passphrase_strength("short".to_string()), FfiPassphraseStrength::TooShort);
        assert_eq!(
            passphrase_strength("eleven chr".to_string()), // 10 chars
            FfiPassphraseStrength::TooShort
        );
    }

    #[test]
    fn long_multi_word_passphrase_is_at_least_good() {
        // 28 characters, one character class (lowercase + spaces) ->
        // "Good" under this heuristic's length bands; a true `Strong`
        // additionally wants either more length or more character
        // variety. The point of this test is "a classic long passphrase
        // is not rated Weak/Fair", not pinning the exact band.
        assert!(
            passphrase_strength("correct horse battery staple".to_string())
                >= FfiPassphraseStrength::Good
        );
    }

    #[test]
    fn minimal_length_single_class_is_weak() {
        assert_eq!(
            passphrase_strength("aaaaaaaaaaaa".to_string()), // 12 lowercase letters
            FfiPassphraseStrength::Weak
        );
    }

    #[test]
    fn mixed_classes_score_at_least_as_high_as_same_length_single_class() {
        let single_class = passphrase_strength("aaaaaaaaaaaaaaaa".to_string()); // 16 chars
        let mixed = passphrase_strength("aA1!aA1!aA1!aA1!".to_string()); // 16 chars, 4 classes
        assert!(mixed >= single_class);
    }

    #[test]
    fn longer_is_never_weaker_at_the_same_character_variety() {
        let shorter = passphrase_strength("aaaaaaaaaaaa".to_string()); // 12
        let longer = passphrase_strength("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()); // 32
        assert!(longer >= shorter);
    }
    #[test]
    fn a_plain_text_export_result_does_not_print_the_export() {
        let result = FfiCxfExportResult {
            data: br#"{"accounts":[{"items":[{"credentials":[{"secret":"JBSWY3DPEHPK3PXP"}]}]}]}"#.to_vec(),
            exported: 1,
            skipped_hotp: 2,
        };

        for printed in [format!("{result:?}"), format!("{result:#?}")] {
            assert_eq!(result.data.len(), 74);
            assert!(printed.contains("data: <74 bytes redacted>"), "{printed}");
            assert!(!printed.contains("JBSWY3") && !printed.contains("accounts"), "{printed}");
            // Not as the list of byte values a derived `Debug` prints either
            // (`J`, `B`, `S` are 74, 66, 83).
            assert!(!printed.contains("74, 66, 83"), "{printed}");
            assert!(printed.contains("exported: 1") && printed.contains("skipped_hotp: 2"), "{printed}");
        }
    }
}
